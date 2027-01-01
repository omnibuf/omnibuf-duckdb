#pragma once

#if (defined(__aarch64__) || defined(_M_ARM64)) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "omnibuf/decoder.hpp"
#include "omnibuf/field0.hpp"
#include "omnibuf/opaque.hpp"
#include "omnibuf/varint.hpp"

namespace omnibuf_duckdb {

inline constexpr size_t kMaxPathDepth = static_cast<size_t>(omnibuf::MAX_CONTAINER_DEPTH);

struct ParsedPath {
  bool valid = false;
  bool all_numeric = false;
  size_t depth = 0;
  std::array<uint32_t, kMaxPathDepth> nums{};
  std::array<std::string_view, kMaxPathDepth> segs{};
  std::array<bool, kMaxPathDepth> seg_is_num{};
};

[[nodiscard]] inline bool parse_field_num_segment(std::string_view seg, uint32_t& out) noexcept {
  if (seg.empty() || seg.size() > 10) return false;
  if (seg[0] < '1' || seg[0] > '9') return false;
  uint64_t val = 0;
  for (char c : seg) {
    if (c < '0' || c > '9') return false;
    val = val * 10u + static_cast<uint64_t>(c - '0');
    if (val > omnibuf::MAX_FIELD_NUMBER) return false;
  }
  out = static_cast<uint32_t>(val);
  return out >= 1u && out <= omnibuf::MAX_FIELD_NUMBER;
}

// Parses dot-separated path ('9.3' or 'location.city') with zero heap allocation.
// Returned string_views alias `path`.
[[nodiscard]] inline ParsedPath parse_path(std::string_view path) noexcept {
  ParsedPath res{};
  if (path.empty()) return res;

  res.all_numeric = true;
  size_t start = 0;
  while (start <= path.size()) {
    if (res.depth >= kMaxPathDepth) {
      res.valid = false;
      return res;
    }
    const size_t dot = path.find('.', start);
    const std::string_view seg =
        (dot == std::string_view::npos) ? path.substr(start) : path.substr(start, dot - start);
    if (seg.empty()) {
      res.valid = false;
      return res;
    }
    uint32_t num = 0;
    const bool is_num = parse_field_num_segment(seg, num);
    res.segs[res.depth] = seg;
    res.seg_is_num[res.depth] = is_num;
    res.nums[res.depth] = num;
    if (!is_num) {
      res.all_numeric = false;
    }
    ++res.depth;
    if (dot == std::string_view::npos) break;
    start = dot + 1;
    if (start == path.size()) {
      // Trailing dot like "9."
      res.valid = false;
      return res;
    }
  }
  res.valid = (res.depth > 0);
  return res;
}

// Chunk-local path cache returning a pointer (never copying 680B ParsedPath per row).
struct PathCache {
  std::array<char, 128> buf{};
  size_t len = 0;
  bool has_cached = false;
  ParsedPath parsed{};
  ParsedPath uncached{};

  [[nodiscard]] const ParsedPath& resolve(std::string_view path) noexcept {
    if (has_cached && path.size() == len &&
        (len == 0 || std::memcmp(buf.data(), path.data(), len) == 0)) [[likely]] {
      return parsed;
    }
    const ParsedPath p = parse_path(path);
    if (path.size() <= buf.size()) {
      if (!path.empty()) {
        std::memcpy(buf.data(), path.data(), path.size());
      }
      len = path.size();
      parsed = p;
      const char* base = path.data();
      for (size_t i = 0; i < parsed.depth; ++i) {
        const size_t off = static_cast<size_t>(parsed.segs[i].data() - base);
        parsed.segs[i] = std::string_view(buf.data() + off, parsed.segs[i].size());
      }
      has_cached = true;
      return parsed;
    }
    has_cached = false;
    uncached = p;
    return uncached;
  }
};

// ---------------------------------------------------------------------------
// Fast raw-pointer Prefix-Varint & wire-hopping primitives
// ---------------------------------------------------------------------------

OMNIBUF_ALWAYS_INLINE inline bool read_tag_fast(const uint8_t*& p,
                                                const uint8_t* end,
                                                uint32_t& fnum,
                                                uint8_t& wt) noexcept {
  const uint8_t b0 = *p;
  if ((b0 & 1u) != 0) [[likely]] {
    fnum = static_cast<uint32_t>(b0 >> 5);
    wt = static_cast<uint8_t>((b0 >> 1) & 0x0Fu);
    ++p;
    return true;
  }
  if ((b0 & 2u) != 0) [[likely]] {
    if (static_cast<size_t>(end - p) < 2) [[unlikely]] return false;
    const uint16_t u = static_cast<uint16_t>(omnibuf::read_u16_le(p) >> 2);
    fnum = static_cast<uint32_t>(u >> 4);
    wt = static_cast<uint8_t>(u & 0x0Fu);
    p += 2;
    return true;
  }
  if ((b0 & 4u) != 0) {
    if (static_cast<size_t>(end - p) < 4) [[unlikely]] return false;
    const uint32_t u = omnibuf::read_u32_le(p) >> 3;
    const uint32_t fn = u >> 4;
    if (fn > omnibuf::MAX_FIELD_NUMBER) [[unlikely]] return false;
    fnum = fn;
    wt = static_cast<uint8_t>(u & 0x0Fu);
    p += 4;
    return true;
  }
  if (b0 == 0) {
    if (static_cast<size_t>(end - p) < 9) [[unlikely]] return false;
    const uint64_t tag = omnibuf::read_u64_le(p + 1);
    if ((tag >> 4) > omnibuf::MAX_FIELD_NUMBER) [[unlikely]] return false;
    fnum = static_cast<uint32_t>(tag >> 4);
    wt = static_cast<uint8_t>(tag & 0x0Fu);
    p += 9;
    return true;
  }
  return false;
}

OMNIBUF_ALWAYS_INLINE inline bool read_len_fast(const uint8_t*& p,
                                                const uint8_t* end,
                                                size_t& out_len) noexcept {
  if (p >= end) [[unlikely]] return false;
  const uint8_t b0 = *p;
  if ((b0 & 1u) != 0) [[likely]] {
    out_len = static_cast<size_t>(b0 >> 1);
    ++p;
    return out_len <= static_cast<size_t>(end - p);
  }
  if ((b0 & 2u) != 0) [[likely]] {
    if (static_cast<size_t>(end - p) < 2) [[unlikely]] return false;
    out_len = static_cast<size_t>(omnibuf::read_u16_le(p) >> 2);
    p += 2;
    return out_len <= static_cast<size_t>(end - p);
  }
  if ((b0 & 4u) != 0) {
    if (static_cast<size_t>(end - p) < 4) [[unlikely]] return false;
    out_len = static_cast<size_t>(omnibuf::read_u32_le(p) >> 3);
    p += 4;
    return out_len <= static_cast<size_t>(end - p);
  }
  if (b0 == 0) {
    if (static_cast<size_t>(end - p) < 9) [[unlikely]] return false;
    const uint64_t v = omnibuf::read_u64_le(p + 1);
    p += 9;
    if (v > static_cast<uint64_t>(end - p)) [[unlikely]] return false;
    out_len = static_cast<size_t>(v);
    return true;
  }
  return false;
}

OMNIBUF_ALWAYS_INLINE inline bool read_varint_raw(const uint8_t* p,
                                                  const uint8_t* end,
                                                  uint64_t& out) noexcept {
  if (p >= end) [[unlikely]] return false;
  const uint8_t b0 = *p;
  if ((b0 & 1u) != 0) [[likely]] {
    out = static_cast<uint64_t>(b0 >> 1);
    return true;
  }
  if ((b0 & 2u) != 0) {
    if (static_cast<size_t>(end - p) < 2) [[unlikely]] return false;
    out = static_cast<uint64_t>(omnibuf::read_u16_le(p) >> 2);
    return true;
  }
  if ((b0 & 4u) != 0) {
    if (static_cast<size_t>(end - p) < 4) [[unlikely]] return false;
    out = static_cast<uint64_t>(omnibuf::read_u32_le(p) >> 3);
    return true;
  }
  if (b0 == 0) {
    if (static_cast<size_t>(end - p) < 9) [[unlikely]] return false;
    out = omnibuf::read_u64_le(p + 1);
    return true;
  }
  return false;
}

// Branchless O(1) field payload skipper covering all 16 wire types (0..15).
OMNIBUF_ALWAYS_INLINE inline bool skip_value_fast(const uint8_t*& p,
                                                  const uint8_t* end,
                                                  uint8_t wt) noexcept {
  if (wt >= omnibuf::WireString) {
    // 10..15: String, Bytes, SubMsg, Array, Map, Extended (all length-delimited)
    size_t len = 0;
    if (!read_len_fast(p, end, len)) [[unlikely]] return false;
    p += len;
    return true;
  }
  if (wt <= omnibuf::WireSint) {
    // 0, 1: WireUint, WireSint -> branchless Prefix-Varint width lookup
    // Nibbles for (vb & 7): 0->9, 1->1, 2->2, 3->1, 4->4, 5->1, 6->2, 7->1
    if (p >= end) [[unlikely]] return false;
    const uint8_t vb = *p;
    if ((vb & 7u) == 0 && vb != 0) [[unlikely]] return false;
    const size_t step = static_cast<size_t>((0x12141219u >> ((vb & 7u) * 4u)) & 0xFu);
    if (static_cast<size_t>(end - p) < step) [[unlikely]] return false;
    p += step;
    return true;
  }
  if (wt >= omnibuf::WireFixed32) {
    // 4..9: even wire types (4,6,8) are 4 bytes; odd wire types (5,7,9) are 8 bytes
    const size_t step = size_t{4} << (wt & 1u);
    if (static_cast<size_t>(end - p) < step) [[unlikely]] return false;
    p += step;
    return true;
  }
  // 2, 3: WireBoolFalse, WireBoolTrue -> 0 payload bytes
  return true;
}

// Fast single-segment WireSubMsg descent.
// Returns:
//   1 = found single segment (sub_ptr, sub_end populated), packet valid
//   0 = absent or corrupt packet
//   2 = multiple WireSubMsg segments for target -> caller invokes slow merge path
// Sets `saw_field0 = true` if any tag with field_num == 0 is encountered.
template <bool TrackField0 = true>
OMNIBUF_ALWAYS_INLINE inline int descend_single_submsg(const uint8_t* p,
                                                       const uint8_t* end,
                                                       uint32_t target,
                                                       const uint8_t*& sub_ptr,
                                                       const uint8_t*& sub_end,
                                                       bool& saw_field0) noexcept {
  int count = 0;
  while (p < end) {
    uint32_t fnum = 0;
    uint8_t wt = 0;
    if (!read_tag_fast(p, end, fnum, wt)) [[unlikely]] return 0;
    if (fnum == 0) [[unlikely]] {
      if (wt != omnibuf::WireSubMsg) [[unlikely]] return 0;
      if constexpr (TrackField0) {
        saw_field0 = true;
      }
      size_t len = 0;
      if (!read_len_fast(p, end, len)) [[unlikely]] return 0;
      p += len;
      continue;
    }
    if (fnum == target) {
      if (wt == omnibuf::WireSubMsg) [[likely]] {
        size_t len = 0;
        if (!read_len_fast(p, end, len)) [[unlikely]] return 0;
        if (count == 0) [[likely]] {
          sub_ptr = p;
          sub_end = p + len;
          count = 1;
        } else {
          return 2;
        }
        p += len;
        continue;
      }
      count = 0;
    }
    if (!skip_value_fast(p, end, wt)) [[unlikely]] return 0;
  }
  return count;
}

// Fast last-write-wins leaf locator over [p, end).
// Sets `saw_field0 = true` if any tag with field_num == 0 is encountered.
template <bool TrackField0 = true>
OMNIBUF_ALWAYS_INLINE inline bool locate_leaf_field(const uint8_t* p,
                                                    const uint8_t* end,
                                                    uint32_t target,
                                                    const uint8_t*& val_ptr,
                                                    uint8_t& out_wt,
                                                    bool& saw_field0) noexcept {
  bool found = false;
  while (p < end) {
    uint32_t fnum = 0;
    uint8_t wt = 0;
    if (!read_tag_fast(p, end, fnum, wt)) [[unlikely]] return false;
    if (fnum == 0) [[unlikely]] {
      if (wt != omnibuf::WireSubMsg) [[unlikely]] return false;
      if constexpr (TrackField0) {
        saw_field0 = true;
      }
      size_t len = 0;
      if (!read_len_fast(p, end, len)) [[unlikely]] return false;
      p += len;
      continue;
    }
    if (fnum == target) {
      val_ptr = p;
      out_wt = wt;
      found = true;
    }
    if (!skip_value_fast(p, end, wt)) [[unlikely]] return false;
  }
  return found;
}

// Zero-alloc leaf locator result (used for fast paths without std::vector overhead).
struct FastLeaf {
  const uint8_t* val_ptr = nullptr;
  const uint8_t* val_end = nullptr;  // end of parent message containing val_ptr
  uint8_t wire_type = 0;
  bool found = false;
};

struct ResolvedField {
  bool found = false;
  uint8_t wire_type = 0;
  std::span<const uint8_t> val_slice{};
  std::span<const uint8_t> parent_msg{};
  uint32_t final_field_num = 0;
  std::vector<uint8_t> owned_buf{};
};

// General numeric path resolver supporting multi-segment split WireSubMsg concatenation.
[[nodiscard]] OMNIBUF_NOINLINE inline ResolvedField resolve_numeric_path(
    std::span<const uint8_t> packet,
    const uint32_t* nums,
    size_t depth) {
  ResolvedField out{};
  if (depth == 0) return out;

  std::span<const uint8_t> cur = packet;
  std::vector<uint8_t> merged_scratch;

  for (size_t level = 0; level + 1 < depth; ++level) {
    const uint32_t target = nums[level];
    std::span<const uint8_t> single{};
    std::vector<uint8_t> multi;
    size_t sub_count = 0;
    const uint8_t* p = cur.data();
    const uint8_t* const end = p + cur.size();

    while (p < end) {
      uint32_t fnum = 0;
      uint8_t wt = 0;
      if (!read_tag_fast(p, end, fnum, wt)) return {};
      if (fnum == 0 && wt != omnibuf::WireSubMsg) return {};

      if (fnum == target) {
        if (wt != omnibuf::WireSubMsg) {
          sub_count = 0;
          single = {};
          multi.clear();
          if (!skip_value_fast(p, end, wt)) return {};
          continue;
        }
        size_t len = 0;
        if (!read_len_fast(p, end, len)) return {};
        if (sub_count == 0) {
          single = std::span<const uint8_t>(p, len);
          sub_count = 1;
        } else {
          if (sub_count == 1) {
            multi.assign(single.begin(), single.end());
          }
          multi.insert(multi.end(), p, p + len);
          ++sub_count;
        }
        p += len;
        continue;
      }

      if (!skip_value_fast(p, end, wt)) return {};
    }

    if (sub_count == 0) return {};
    if (sub_count == 1) [[likely]] {
      cur = single;
    } else {
      merged_scratch = std::move(multi);
      cur = merged_scratch;
    }
  }

  const uint32_t final_target = nums[depth - 1];
  const uint8_t* val_ptr = nullptr;
  uint8_t wt = 0;
  bool dummy_f0 = false;
  if (!locate_leaf_field(cur.data(), cur.data() + cur.size(), final_target, val_ptr, wt,
                         dummy_f0)) {
    return {};
  }

  out.found = true;
  out.wire_type = wt;
  out.final_field_num = final_target;
  if (!merged_scratch.empty()) {
    const size_t val_off = static_cast<size_t>(val_ptr - merged_scratch.data());
    out.owned_buf = std::move(merged_scratch);
    out.parent_msg = out.owned_buf;
    out.val_slice =
        std::span<const uint8_t>(out.owned_buf.data() + val_off, out.owned_buf.size() - val_off);
  } else {
    out.parent_msg = cur;
    out.val_slice =
        std::span<const uint8_t>(val_ptr, static_cast<size_t>((cur.data() + cur.size()) - val_ptr));
  }
  return out;
}

[[nodiscard]] inline std::shared_ptr<omnibuf::SchemaMeta> extract_local_field0(
    std::span<const uint8_t> msg,
    omnibuf::DecodeState& state) {
  std::shared_ptr<omnibuf::SchemaMeta> merged;
  const uint8_t* p = msg.data();
  const uint8_t* const end = p + msg.size();
  while (p < end) {
    uint32_t fnum = 0;
    uint8_t wt = 0;
    if (!read_tag_fast(p, end, fnum, wt)) return nullptr;
    if (fnum == 0) {
      if (wt != omnibuf::WireSubMsg) return nullptr;
      size_t len = 0;
      if (!read_len_fast(p, end, len)) return nullptr;
      auto meta_res = omnibuf::decode_schema_meta(std::span<const uint8_t>(p, len), 1, state);
      if (!meta_res) return nullptr;
      omnibuf::merge_schema_meta_in_place(merged, std::move(meta_res.value()));
      p += len;
      continue;
    }
    if (!skip_value_fast(p, end, wt)) return nullptr;
  }
  return merged;
}

[[nodiscard]] inline bool find_field_num_by_name(const omnibuf::SchemaMeta* meta,
                                                 std::string_view name,
                                                 uint32_t& out) noexcept {
  if (!meta) return false;
  for (const auto& [fnum, fname] : meta->fields) {
    if (fname == name) {
      out = fnum;
      return true;
    }
  }
  return false;
}

// General named/mixed path resolver (handles multiple Field #0 blocks, inline child Field #0s,
// and multi-segment WireSubMsg concatenation).
[[nodiscard]] OMNIBUF_NOINLINE inline ResolvedField resolve_named_path(
    std::span<const uint8_t> packet,
    const ParsedPath& path) {
  if (!path.valid || path.depth == 0) return {};

  omnibuf::DecodeState state{};
  std::span<const uint8_t> cur = packet;
  std::vector<uint8_t> merged_scratch;
  std::shared_ptr<omnibuf::SchemaMeta> inherited_meta;

  for (size_t level = 0; level < path.depth; ++level) {
    std::shared_ptr<omnibuf::SchemaMeta> local_meta = extract_local_field0(cur, state);
    std::shared_ptr<omnibuf::SchemaMeta> active_meta;
    if (inherited_meta && local_meta) {
      active_meta = omnibuf::merge_schema_meta(inherited_meta, local_meta);
    } else if (local_meta) {
      active_meta = local_meta;
    } else {
      active_meta = inherited_meta;
    }

    uint32_t target = 0;
    if (path.seg_is_num[level]) {
      target = path.nums[level];
    } else {
      if (!find_field_num_by_name(active_meta.get(), path.segs[level], target)) {
        return {};
      }
    }

    if (level + 1 == path.depth) {
      const uint8_t* val_ptr = nullptr;
      uint8_t wt = 0;
      bool dummy_f0 = false;
      if (!locate_leaf_field(cur.data(), cur.data() + cur.size(), target, val_ptr, wt, dummy_f0)) {
        return {};
      }
      ResolvedField out{};
      out.found = true;
      out.wire_type = wt;
      out.final_field_num = target;
      if (!merged_scratch.empty()) {
        const size_t val_off = static_cast<size_t>(val_ptr - merged_scratch.data());
        out.owned_buf = std::move(merged_scratch);
        out.parent_msg = out.owned_buf;
        out.val_slice = std::span<const uint8_t>(out.owned_buf.data() + val_off,
                                                 out.owned_buf.size() - val_off);
      } else {
        out.parent_msg = cur;
        out.val_slice = std::span<const uint8_t>(
            val_ptr, static_cast<size_t>((cur.data() + cur.size()) - val_ptr));
      }
      return out;
    }

    // Descend into WireSubMsg for `target`.
    std::span<const uint8_t> single{};
    std::vector<uint8_t> multi;
    size_t sub_count = 0;
    const uint8_t* p = cur.data();
    const uint8_t* const end = p + cur.size();
    while (p < end) {
      uint32_t fnum = 0;
      uint8_t wt = 0;
      if (!read_tag_fast(p, end, fnum, wt)) return {};
      if (fnum == 0 && wt != omnibuf::WireSubMsg) return {};
      if (fnum == target) {
        if (wt == omnibuf::WireSubMsg) {
          size_t len = 0;
          if (!read_len_fast(p, end, len)) return {};
          if (sub_count == 0) {
            single = std::span<const uint8_t>(p, len);
            sub_count = 1;
          } else {
            if (sub_count == 1) {
              multi.assign(single.begin(), single.end());
            }
            multi.insert(multi.end(), p, p + len);
            ++sub_count;
          }
          p += len;
          continue;
        }
        sub_count = 0;
        single = {};
        multi.clear();
      }
      if (!skip_value_fast(p, end, wt)) return {};
    }

    if (sub_count == 0) return {};
    if (sub_count == 1) {
      cur = single;
    } else {
      merged_scratch = std::move(multi);
      cur = merged_scratch;
    }

    std::shared_ptr<omnibuf::SchemaMeta> next_inherited;
    if (active_meta) {
      auto it = active_meta->children.find(target);
      if (it != active_meta->children.end()) {
        next_inherited = it->second;
      }
    }
    inherited_meta = std::move(next_inherited);
  }
  return {};
}

// ---------------------------------------------------------------------------
// Thread-local Field #0 Schema-to-Numeric-Path Cache
// ---------------------------------------------------------------------------

OMNIBUF_ALWAYS_INLINE inline bool bytes_equal_fast(const uint8_t* a,
                                                   const uint8_t* b,
                                                   size_t n) noexcept {
#if (defined(__aarch64__) || defined(_M_ARM64)) && defined(__ARM_NEON)
  if (n >= 32 && n <= 4096) [[likely]] {
    uint8x16_t acc0 = vdupq_n_u8(0);
    uint8x16_t acc1 = vdupq_n_u8(0);
    size_t i = 0;
    for (; i + 32 <= n; i += 32) {
      acc0 = vorrq_u8(acc0, veorq_u8(vld1q_u8(a + i), vld1q_u8(b + i)));
      acc1 = vorrq_u8(acc1, veorq_u8(vld1q_u8(a + i + 16), vld1q_u8(b + i + 16)));
    }
    if (i < n) {
      acc0 = vorrq_u8(acc0, veorq_u8(vld1q_u8(a + n - 32), vld1q_u8(b + n - 32)));
      acc1 = vorrq_u8(acc1, veorq_u8(vld1q_u8(a + n - 16), vld1q_u8(b + n - 16)));
    }
    return vmaxvq_u32(vreinterpretq_u32_u8(vorrq_u8(acc0, acc1))) == 0;
  }
#endif
  return n == 0 || std::memcmp(a, b, n) == 0;
}

inline uint64_t hash_bytes_fast(const uint8_t* p, size_t n, uint64_t seed) noexcept {
  uint64_t h = seed ^ (static_cast<uint64_t>(n) * 0x9E3779B97F4A7C15ULL);
  while (n >= 8) {
    h ^= omnibuf::read_u64_le(p);
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 31;
    p += 8;
    n -= 8;
  }
  while (n > 0) {
    h ^= static_cast<uint64_t>(*p++);
    h *= 0x94D049BB133111EBULL;
    --n;
  }
  return h ^ (h >> 30);
}

struct Field0CacheEntry {
  uint64_t hash = 0;
  uint32_t f0_len = 0;
  uint16_t path_len = 0;
  uint8_t depth = 0;
  bool valid = false;
  bool resolved = false;
  std::array<uint32_t, kMaxPathDepth> nums{};
  std::array<char, 128> path_bytes{};
  std::vector<uint8_t> f0_bytes{};
};

struct Field0PathCache {
  static constexpr size_t kSlots = 16;
  static constexpr size_t kMaxCachedF0Bytes = 65536;

  std::array<Field0CacheEntry, kSlots> slots{};
  size_t last_slot = 0;
  size_t next_evict = 0;

  [[nodiscard]] const Field0CacheEntry* match_mru_path(std::string_view path_sv) const noexcept {
    const auto& e = slots[last_slot];
    if (e.valid && e.path_len == path_sv.size() &&
        (path_sv.empty() || std::memcmp(e.path_bytes.data(), path_sv.data(), path_sv.size()) == 0)) {
      return &e;
    }
    return nullptr;
  }

  [[nodiscard]] OMNIBUF_NOINLINE const Field0CacheEntry* lookup_or_insert(
      std::string_view path_sv,
      const ParsedPath& parsed,
      const uint8_t* f0_ptr,
      size_t f0_len) {
    if (path_sv.size() > 128u || f0_len > kMaxCachedF0Bytes) {
      return nullptr;
    }
    const uint64_t path_h = hash_bytes_fast(reinterpret_cast<const uint8_t*>(path_sv.data()),
                                            path_sv.size(), 0x243F6A8885A308D3ULL);
    const uint64_t h = hash_bytes_fast(f0_ptr, f0_len, path_h);

    for (size_t i = 0; i < kSlots; ++i) {
      const auto& e = slots[i];
      if (e.valid && e.hash == h && e.f0_len == f0_len && e.path_len == path_sv.size() &&
          (path_sv.empty() ||
           std::memcmp(e.path_bytes.data(), path_sv.data(), path_sv.size()) == 0) &&
          bytes_equal_fast(e.f0_bytes.data(), f0_ptr, f0_len)) {
        last_slot = i;
        return &e;
      }
    }

    // Cache miss: strictly decode & validate Field #0 once via omnibuf::decode_schema_meta.
    omnibuf::DecodeState state{};
    auto meta_res = omnibuf::decode_schema_meta(std::span<const uint8_t>(f0_ptr, f0_len), 1, state);
    if (!meta_res) {
      return nullptr;
    }
    const omnibuf::SchemaMeta* cur_meta = meta_res.value().get();

    std::array<uint32_t, kMaxPathDepth> resolved_nums{};
    bool all_resolved = true;
    for (size_t level = 0; level < parsed.depth; ++level) {
      uint32_t target = 0;
      if (parsed.seg_is_num[level]) {
        target = parsed.nums[level];
      } else {
        if (!find_field_num_by_name(cur_meta, parsed.segs[level], target)) {
          all_resolved = false;
          break;
        }
      }
      resolved_nums[level] = target;
      if (level + 1 < parsed.depth) {
        if (cur_meta) {
          auto it = cur_meta->children.find(target);
          cur_meta = (it != cur_meta->children.end()) ? it->second.get() : nullptr;
        } else {
          cur_meta = nullptr;
        }
      }
    }

    size_t slot_idx = next_evict;
    next_evict = (next_evict + 1u) & (kSlots - 1u);
    auto& slot = slots[slot_idx];
    slot.hash = h;
    slot.f0_len = static_cast<uint32_t>(f0_len);
    slot.path_len = static_cast<uint16_t>(path_sv.size());
    slot.depth = static_cast<uint8_t>(parsed.depth);
    slot.valid = true;
    slot.resolved = all_resolved;
    slot.nums = resolved_nums;
    if (!path_sv.empty()) {
      std::memcpy(slot.path_bytes.data(), path_sv.data(), path_sv.size());
    }
    slot.f0_bytes.assign(f0_ptr, f0_ptr + f0_len);
    last_slot = slot_idx;
    return &slot;
  }
};

inline Field0PathCache& get_field0_cache() noexcept {
  thread_local Field0PathCache cache{};
  return cache;
}

// Fast zero-alloc depth-N numeric hopper over [p, end).
// Returns:
//   1 = found single-segment path (`out` populated)
//   0 = absent or invalid packet
//   2 = multi-segment submsg encountered -> caller must invoke slow resolve_numeric_path
// Sets `saw_field0 = true` if any fnum == 0 was encountered in [p, end) or any traversed submsg.
OMNIBUF_ALWAYS_INLINE inline int resolve_numeric_fast_slice(const uint8_t* p,
                                                            const uint8_t* end,
                                                            const uint32_t* nums,
                                                            size_t depth,
                                                            FastLeaf& out,
                                                            bool& saw_field0) noexcept {
  if (depth == 1) {
    const uint8_t* val_ptr = nullptr;
    uint8_t wt = 0;
    if (!locate_leaf_field(p, end, nums[0], val_ptr, wt, saw_field0)) {
      return 0;
    }
    out = {val_ptr, end, wt, true};
    return 1;
  }
  if (depth == 2) {
    const uint8_t* sub_ptr = nullptr;
    const uint8_t* sub_end = nullptr;
    const int d = descend_single_submsg(p, end, nums[0], sub_ptr, sub_end, saw_field0);
    if (d != 1) return d;
    const uint8_t* val_ptr = nullptr;
    uint8_t wt = 0;
    if (!locate_leaf_field(sub_ptr, sub_end, nums[1], val_ptr, wt, saw_field0)) {
      return 0;
    }
    out = {val_ptr, sub_end, wt, true};
    return 1;
  }

  const uint8_t* cur_p = p;
  const uint8_t* cur_end = end;
  for (size_t level = 0; level + 1 < depth; ++level) {
    const uint8_t* sub_ptr = nullptr;
    const uint8_t* sub_end = nullptr;
    const int d = descend_single_submsg(cur_p, cur_end, nums[level], sub_ptr, sub_end, saw_field0);
    if (d != 1) return d;
    cur_p = sub_ptr;
    cur_end = sub_end;
  }
  const uint8_t* val_ptr = nullptr;
  uint8_t wt = 0;
  if (!locate_leaf_field(cur_p, cur_end, nums[depth - 1], val_ptr, wt, saw_field0)) {
    return 0;
  }
  out = {val_ptr, cur_end, wt, true};
  return 1;
}

// General path resolver using Field #0 cache when possible (used by array/submsg/non-const paths).
[[nodiscard]] inline ResolvedField resolve_path_cached(std::span<const uint8_t> packet,
                                                       std::string_view path_sv,
                                                       const ParsedPath& path,
                                                       Field0PathCache& f0_cache,
                                                       const Field0CacheEntry*& active_entry) {
  if (!path.valid) return {};
  const uint8_t* const pkt_ptr = packet.data();
  const uint8_t* const pkt_end = pkt_ptr + packet.size();

  if (path.all_numeric) [[likely]] {
    const uint8_t* p = pkt_ptr;
    if (p < pkt_end && *p == 0x19u) {
      ++p;
      size_t f0_len = 0;
      if (!read_len_fast(p, pkt_end, f0_len)) [[unlikely]] return {};
      p += f0_len;
    }
    const uint8_t* cur_p = p;
    const uint8_t* cur_end = pkt_end;
    bool dummy_f0 = false;
    for (size_t level = 0; level + 1 < path.depth; ++level) {
      const uint8_t* sub_ptr = nullptr;
      const uint8_t* sub_end = nullptr;
      const int d =
          descend_single_submsg(cur_p, cur_end, path.nums[level], sub_ptr, sub_end, dummy_f0);
      if (d == 0) return {};
      if (d == 2) [[unlikely]] {
        return resolve_numeric_path(packet, path.nums.data(), path.depth);
      }
      cur_p = sub_ptr;
      cur_end = sub_end;
    }
    const uint32_t final_target = path.nums[path.depth - 1];
    const uint8_t* val_ptr = nullptr;
    uint8_t wt = 0;
    if (!locate_leaf_field(cur_p, cur_end, final_target, val_ptr, wt, dummy_f0)) {
      return {};
    }
    ResolvedField out{};
    out.found = true;
    out.wire_type = wt;
    out.final_field_num = final_target;
    out.parent_msg = std::span<const uint8_t>(cur_p, static_cast<size_t>(cur_end - cur_p));
    out.val_slice = std::span<const uint8_t>(val_ptr, static_cast<size_t>(cur_end - val_ptr));
    return out;
  }

  // Named or mixed path: check leading Field #0 cache first.
  if (pkt_ptr < pkt_end && *pkt_ptr == 0x19u) [[likely]] {
    const uint8_t* f0_p = pkt_ptr + 1;
    size_t f0_len = 0;
    if (read_len_fast(f0_p, pkt_end, f0_len)) [[likely]] {
      const uint8_t* const f0_end = f0_p + f0_len;
      const Field0CacheEntry* entry = active_entry;
      if (!entry || entry->f0_len != f0_len || entry->path_len != path_sv.size() ||
          (path_sv.size() > 0 &&
           std::memcmp(entry->path_bytes.data(), path_sv.data(), path_sv.size()) != 0) ||
          !bytes_equal_fast(entry->f0_bytes.data(), f0_p, f0_len)) [[unlikely]] {
        entry = f0_cache.lookup_or_insert(path_sv, path, f0_p, f0_len);
        if (entry) active_entry = entry;
      }
      if (entry && entry->resolved) [[likely]] {
        const uint8_t* cur_p = f0_end;
        const uint8_t* cur_end = pkt_end;
        bool saw_f0 = false;
        bool need_fallback = false;
        for (size_t level = 0; level + 1 < entry->depth; ++level) {
          const uint8_t* sub_ptr = nullptr;
          const uint8_t* sub_end = nullptr;
          const int d =
              descend_single_submsg(cur_p, cur_end, entry->nums[level], sub_ptr, sub_end, saw_f0);
          if (saw_f0 || d == 2) [[unlikely]] {
            need_fallback = true;
            break;
          }
          if (d == 0) return {};
          cur_p = sub_ptr;
          cur_end = sub_end;
        }
        if (!need_fallback) [[likely]] {
          const uint32_t final_target = entry->nums[entry->depth - 1];
          const uint8_t* val_ptr = nullptr;
          uint8_t wt = 0;
          const bool ok = locate_leaf_field(cur_p, cur_end, final_target, val_ptr, wt, saw_f0);
          if (!saw_f0) [[likely]] {
            if (!ok) return {};
            ResolvedField out{};
            out.found = true;
            out.wire_type = wt;
            out.final_field_num = final_target;
            out.parent_msg =
                std::span<const uint8_t>(cur_p, static_cast<size_t>(cur_end - cur_p));
            out.val_slice =
                std::span<const uint8_t>(val_ptr, static_cast<size_t>(cur_end - val_ptr));
            return out;
          }
        }
      }
    }
  }
  return resolve_named_path(packet, path);
}

[[nodiscard]] inline const char* wire_type_name(uint8_t wt) noexcept {
  switch (wt) {
    case omnibuf::WireUint:
      return "uint";
    case omnibuf::WireSint:
      return "sint";
    case omnibuf::WireBoolFalse:
    case omnibuf::WireBoolTrue:
      return "bool";
    case omnibuf::WireFixed32:
      return "fixed32";
    case omnibuf::WireFixed64:
      return "fixed64";
    case omnibuf::WireSfixed32:
      return "sfixed32";
    case omnibuf::WireSfixed64:
      return "sfixed64";
    case omnibuf::WireFloat32:
      return "float32";
    case omnibuf::WireFloat64:
      return "float64";
    case omnibuf::WireString:
      return "string";
    case omnibuf::WireBytes:
      return "bytes";
    case omnibuf::WireSubMsg:
      return "submsg";
    case omnibuf::WireArray:
      return "array";
    case omnibuf::WireMap:
      return "map";
    case omnibuf::WireExtended:
      return "ext";
    default:
      return nullptr;
  }
}

}  // namespace omnibuf_duckdb
