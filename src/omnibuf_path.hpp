#pragma once

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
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

// Chunk-local path cache to avoid re-parsing constant path literals across 2048 rows.
struct PathCache {
  std::array<char, 128> buf{};
  size_t len = 0;
  bool has_cached = false;
  ParsedPath parsed{};

  [[nodiscard]] ParsedPath resolve(std::string_view path) noexcept {
    if (has_cached && path.size() == len &&
        (len == 0 || std::memcmp(buf.data(), path.data(), len) == 0)) {
      return parsed;
    }
    const ParsedPath p = parse_path(path);
    if (path.size() <= buf.size()) {
      if (!path.empty()) {
        std::memcpy(buf.data(), path.data(), path.size());
      }
      len = path.size();
      parsed = p;
      // Rebind string_views to internal buffer so cached views remain valid across rows.
      const char* base = path.data();
      for (size_t i = 0; i < parsed.depth; ++i) {
        const size_t off = static_cast<size_t>(parsed.segs[i].data() - base);
        parsed.segs[i] = std::string_view(buf.data() + off, parsed.segs[i].size());
      }
      has_cached = true;
      return parsed;
    }
    has_cached = false;
    return p;
  }
};

struct ResolvedField {
  bool found = false;
  uint8_t wire_type = 0;
  // Points to the value bytes (immediately after the field tag) of the last matching field.
  // If `owned_buf` is non-empty, `val_slice` aliases `owned_buf`.
  std::span<const uint8_t> val_slice{};
  // Full parent message slice containing the final target field (used for multi-segment
  // submessages and repeated WireArray concatenation).
  std::span<const uint8_t> parent_msg{};
  uint32_t final_field_num = 0;
  std::vector<uint8_t> owned_buf{};
};

// Fast zero-alloc header-hop for numeric paths (no Field #0 parse).
// Falls back to `owned_buf` only in the rare case of a split multi-segment intermediate submessage.
[[nodiscard]] inline ResolvedField resolve_numeric_path(std::span<const uint8_t> packet,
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
    size_t pos = 0;
    const size_t n = cur.size();
    const uint8_t* const base = cur.data();

    while (pos < n) {
      uint32_t fnum = 0;
      uint8_t wt = 0;
      const uint8_t b0 = base[pos];
      if ((b0 & 1u) != 0) [[likely]] {
        fnum = static_cast<uint32_t>(b0 >> 5);
        wt = static_cast<uint8_t>((b0 >> 1) & 0x0Fu);
        ++pos;
      } else if ((b0 & 2u) != 0 && pos + 2 <= n) {
        const uint16_t u = static_cast<uint16_t>(omnibuf::read_u16_le(base + pos) >> 2);
        fnum = static_cast<uint32_t>(u >> 4);
        wt = static_cast<uint8_t>(u & 0x0Fu);
        pos += 2;
      } else {
        const auto [tag, tn] = omnibuf::decode_varint(cur.subspan(pos));
        if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) return {};
        fnum = static_cast<uint32_t>(tag >> 4);
        wt = static_cast<uint8_t>(tag & 0x0Fu);
        pos += tn;
      }

      if (fnum == 0 && wt != omnibuf::WireSubMsg) return {};

      if (fnum == target) {
        if (wt != omnibuf::WireSubMsg) {
          sub_count = 0;
          single = {};
          multi.clear();
          const auto sk = omnibuf::fast_skip_value(cur, pos, wt);
          if (!sk.ok) return {};
          pos = sk.next_pos;
          continue;
        }
        const auto sl = omnibuf::read_len_slice_fast(cur, pos, 0);
        if (!sl) return {};
        if (sub_count == 0) {
          single = sl.span();
          sub_count = 1;
        } else {
          if (sub_count == 1) {
            multi.assign(single.begin(), single.end());
          }
          multi.insert(multi.end(), sl.ptr, sl.ptr + sl.len);
          ++sub_count;
        }
        pos = sl.next_pos;
        continue;
      }

      const auto sk = omnibuf::fast_skip_value(cur, pos, wt);
      if (!sk.ok) return {};
      pos = sk.next_pos;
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
  const auto loc = omnibuf::locate_field_mask_fast(cur, final_target, 0xFFFFu);
  if (!loc.packet_valid || !loc.ok) return {};

  out.found = true;
  out.wire_type = loc.wire_type;
  out.final_field_num = final_target;
  if (!merged_scratch.empty()) {
    const size_t val_off = static_cast<size_t>(loc.val_slice.data() - merged_scratch.data());
    out.owned_buf = std::move(merged_scratch);
    out.parent_msg = out.owned_buf;
    out.val_slice = std::span<const uint8_t>(out.owned_buf.data() + val_off, loc.val_slice.size());
  } else {
    out.parent_msg = cur;
    out.val_slice = loc.val_slice;
  }
  return out;
}

[[nodiscard]] inline std::shared_ptr<omnibuf::SchemaMeta> extract_local_field0(
    std::span<const uint8_t> msg,
    omnibuf::DecodeState& state) {
  std::shared_ptr<omnibuf::SchemaMeta> merged;
  size_t pos = 0;
  const size_t n = msg.size();
  while (pos < n) {
    const auto [tag, tn] = omnibuf::decode_varint(msg.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) return nullptr;
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum == 0) {
      if (wt != omnibuf::WireSubMsg) return nullptr;
      auto body_res = omnibuf::read_len_slice(msg, pos, 0);
      if (!body_res) return nullptr;
      auto meta_res = omnibuf::decode_schema_meta(body_res.value().slice, 1, state);
      if (!meta_res) return nullptr;
      omnibuf::merge_schema_meta_in_place(merged, std::move(meta_res.value()));
      pos = body_res.value().next_pos;
      continue;
    }
    const auto sk = omnibuf::fast_skip_value(msg, pos, wt);
    if (!sk.ok) return nullptr;
    pos = sk.next_pos;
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

// Resolves named or mixed paths using Field #0 metadata (supporting root SchemaMeta::children
// as well as inline Field #0 inside nested submessages).
[[nodiscard]] inline ResolvedField resolve_named_path(std::span<const uint8_t> packet,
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
      const auto loc = omnibuf::locate_field_mask_fast(cur, target, 0xFFFFu);
      if (!loc.packet_valid || !loc.ok) return {};
      ResolvedField out{};
      out.found = true;
      out.wire_type = loc.wire_type;
      out.final_field_num = target;
      if (!merged_scratch.empty()) {
        const size_t val_off = static_cast<size_t>(loc.val_slice.data() - merged_scratch.data());
        out.owned_buf = std::move(merged_scratch);
        out.parent_msg = out.owned_buf;
        out.val_slice =
            std::span<const uint8_t>(out.owned_buf.data() + val_off, loc.val_slice.size());
      } else {
        out.parent_msg = cur;
        out.val_slice = loc.val_slice;
      }
      return out;
    }

    // Descend into WireSubMsg for `target`.
    std::span<const uint8_t> single{};
    std::vector<uint8_t> multi;
    size_t sub_count = 0;
    size_t pos = 0;
    const size_t n = cur.size();
    while (pos < n) {
      const auto [tag, tn] = omnibuf::decode_varint(cur.subspan(pos));
      if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) return {};
      pos += tn;
      const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
      const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
      if (fnum == 0 && wt != omnibuf::WireSubMsg) return {};
      if (fnum == target && wt == omnibuf::WireSubMsg) {
        const auto sl = omnibuf::read_len_slice_fast(cur, pos, 0);
        if (!sl) return {};
        if (sub_count == 0) {
          single = sl.span();
          sub_count = 1;
        } else {
          if (sub_count == 1) {
            multi.assign(single.begin(), single.end());
          }
          multi.insert(multi.end(), sl.ptr, sl.ptr + sl.len);
          ++sub_count;
        }
        pos = sl.next_pos;
        continue;
      }
      const auto sk = omnibuf::fast_skip_value(cur, pos, wt);
      if (!sk.ok) return {};
      pos = sk.next_pos;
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

[[nodiscard]] inline ResolvedField resolve_path(std::span<const uint8_t> packet,
                                                const ParsedPath& path) {
  if (!path.valid) return {};
  if (path.all_numeric) [[likely]] {
    return resolve_numeric_path(packet, path.nums.data(), path.depth);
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
