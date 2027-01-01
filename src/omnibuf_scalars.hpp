#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "duckdb_extension.h"
#include "omnibuf/blind.hpp"
#include "omnibuf/decoder.hpp"
#include "omnibuf/field0.hpp"
#include "omnibuf/opaque.hpp"
#include "omnibuf/utf8.hpp"
#include "omnibuf/varint.hpp"
#include "omnibuf_json.hpp"
#include "omnibuf_path.hpp"

namespace omnibuf_duckdb {

static_assert(sizeof(duckdb_string_t) == 16, "duckdb_string_t ABI must be 16 bytes");
static_assert(sizeof(duckdb_string_t{}.value.inlined.inlined) == 12,
              "duckdb_string_t inline capacity must be 12 bytes");

OMNIBUF_ALWAYS_INLINE inline std::span<const uint8_t> string_t_bytes(
    const duckdb_string_t& s) noexcept {
  const uint32_t len = s.value.inlined.length;
  const char* ptr = (len <= 12u) ? s.value.inlined.inlined : s.value.pointer.ptr;
  return {reinterpret_cast<const uint8_t*>(ptr), static_cast<size_t>(len)};
}

OMNIBUF_ALWAYS_INLINE inline std::string_view string_t_view(const duckdb_string_t& s) noexcept {
  const uint32_t len = s.value.inlined.length;
  const char* ptr = (len <= 12u) ? s.value.inlined.inlined : s.value.pointer.ptr;
  return {ptr, static_cast<size_t>(len)};
}

// Inline short-string copy (0..12 bytes) avoiding libc memcpy call overhead on hot paths.
OMNIBUF_ALWAYS_INLINE inline void copy_short_inline(char* dst,
                                                    const uint8_t* src,
                                                    size_t len) noexcept {
  if (len >= 8) {
    std::memcpy(dst, src, 8);
    std::memcpy(dst + len - 4, src + len - 4, 4);
  } else if (len >= 4) {
    std::memcpy(dst, src, 4);
    std::memcpy(dst + len - 4, src + len - 4, 4);
  } else if (len > 0) {
    dst[0] = static_cast<char>(src[0]);
    if (len >= 2) {
      dst[len - 1] = static_cast<char>(src[len - 1]);
      dst[len >> 1] = static_cast<char>(src[len >> 1]);
    }
  }
}

// Writes a string/blob directly into a flat DuckDB output vector.
// For <= 12 bytes, writes the zero-padded inlined duckdb_string_t directly (zero C API calls).
// For > 12 bytes, delegates to duckdb_vector_assign_string_element_len (StringHeap safe).
OMNIBUF_ALWAYS_INLINE inline void assign_vector_bytes_fast(duckdb_vector vec,
                                                           duckdb_string_t* out_data,
                                                           idx_t row,
                                                           const void* ptr,
                                                           size_t len) noexcept {
  if (len <= 12u) [[likely]] {
    duckdb_string_t& dst = out_data[row];
    std::memset(&dst, 0, sizeof(dst));
    dst.value.inlined.length = static_cast<uint32_t>(len);
    if (len > 0) [[likely]] {
      copy_short_inline(dst.value.inlined.inlined, static_cast<const uint8_t*>(ptr), len);
    }
    return;
  }
  duckdb_vector_assign_string_element_len(vec, row, static_cast<const char*>(ptr),
                                          static_cast<idx_t>(len));
}

inline void assign_vector_bytes(duckdb_vector vec, idx_t row, const void* ptr, size_t len) {
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(vec));
  assign_vector_bytes_fast(vec, out_data, row, ptr, len);
}

OMNIBUF_NOINLINE inline uint64_t* ensure_out_validity(duckdb_vector output) {
  duckdb_vector_ensure_validity_writable(output);
  return duckdb_vector_get_validity(output);
}

OMNIBUF_ALWAYS_INLINE inline void set_row_null(duckdb_vector output,
                                               uint64_t*& out_validity,
                                               idx_t row) {
  if (!out_validity) [[unlikely]] {
    out_validity = ensure_out_validity(output);
  }
  out_validity[row >> 6] &= ~(uint64_t{1} << (row & 63u));
}

OMNIBUF_ALWAYS_INLINE inline bool row_is_valid(const uint64_t* validity, idx_t row) noexcept {
  return validity == nullptr || ((validity[row >> 6] & (uint64_t{1} << (row & 63u))) != 0);
}

// Detects whether all `count` rows in a non-null duckdb_string_t vector share the exact
// same 16-byte representation (true for DuckDB flattened constant path literals).
[[nodiscard]] inline bool is_const_string_vector(const duckdb_string_t* data,
                                                 const uint64_t* val,
                                                 idx_t count) noexcept {
  if (val != nullptr || count == 0) return false;
  uint64_t p0_lo = 0;
  uint64_t p0_hi = 0;
  std::memcpy(&p0_lo, reinterpret_cast<const char*>(&data[0]), 8);
  std::memcpy(&p0_hi, reinterpret_cast<const char*>(&data[0]) + 8, 8);
  for (idx_t r = 1; r < count; ++r) {
    uint64_t r_lo = 0;
    uint64_t r_hi = 0;
    std::memcpy(&r_lo, reinterpret_cast<const char*>(&data[r]), 8);
    std::memcpy(&r_hi, reinterpret_cast<const char*>(&data[r]) + 8, 8);
    if (((r_lo ^ p0_lo) | (r_hi ^ p0_hi)) != 0) [[unlikely]] {
      return false;
    }
  }
  return true;
}

OMNIBUF_ALWAYS_INLINE inline bool same_string_t(const duckdb_string_t& a,
                                                const duckdb_string_t& b) noexcept {
  uint64_t a0 = 0;
  uint64_t a1 = 0;
  uint64_t b0 = 0;
  uint64_t b1 = 0;
  std::memcpy(&a0, reinterpret_cast<const char*>(&a), 8);
  std::memcpy(&a1, reinterpret_cast<const char*>(&a) + 8, 8);
  std::memcpy(&b0, reinterpret_cast<const char*>(&b), 8);
  std::memcpy(&b1, reinterpret_cast<const char*>(&b) + 8, 8);
  return ((a0 ^ b0) | (a1 ^ b1)) == 0;
}

[[nodiscard]] inline bool all_rows_null(const uint64_t* val, idx_t count) noexcept {
  if (!val || count == 0) return false;
  const idx_t full_words = count >> 6;
  for (idx_t w = 0; w < full_words; ++w) {
    if (val[w] != 0) return false;
  }
  const idx_t rem = count & 63u;
  if (rem > 0) {
    const uint64_t mask = (uint64_t{1} << rem) - 1u;
    if ((val[full_words] & mask) != 0) return false;
  }
  return true;
}

// Helper to mark all rows in [0, count) as NULL.
OMNIBUF_NOINLINE inline void set_all_rows_null(duckdb_vector output, idx_t count) {
  duckdb_vector_ensure_validity_writable(output);
  uint64_t* out_val = duckdb_vector_get_validity(output);
  const idx_t words = (count + 63u) >> 6;
  std::memset(out_val, 0, static_cast<size_t>(words) * sizeof(uint64_t));
}

// ---------------------------------------------------------------------------
// Generic High-Performance Chunk Dispatcher for Leaf Path Getters
// ---------------------------------------------------------------------------
// `on_leaf(row, val_ptr, val_end, wire_type, out_val)` is invoked whenever a
// leaf field is located; on absence/error, `set_row_null` is called.
template <typename LeafFn>
inline void execute_leaf_getter(duckdb_data_chunk input,
                                duckdb_vector output,
                                LeafFn&& on_leaf) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  if (count == 0) return;

  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  uint64_t* out_val = nullptr;

  if (is_const_string_vector(path_data, path_val, count)) [[likely]] {
    const std::string_view path_sv = string_t_view(path_data[0]);
    const ParsedPath parsed = parse_path(path_sv);
    if (!parsed.valid) [[unlikely]] {
      set_all_rows_null(output, count);
      return;
    }

    if (parsed.all_numeric) {
      const size_t depth = parsed.depth;
      const bool no_nulls = (blob_val == nullptr);

      if (depth == 1) {
        const uint32_t t0 = parsed.nums[0];
        if (no_nulls) [[likely]] {
          for (idx_t row = 0; row < count; ++row) {
            const auto bytes = string_t_bytes(blob_data[row]);
            const uint8_t* p = bytes.data();
            const uint8_t* const end = p + bytes.size();
            if (p < end && *p == 0x19u) {
              ++p;
              size_t f0_len = 0;
              if (!read_len_fast(p, end, f0_len)) [[unlikely]] {
                set_row_null(output, out_val, row);
                continue;
              }
              p += f0_len;
            }
            const uint8_t* val_ptr = nullptr;
            uint8_t wt = 0;
            bool dummy_f0 = false;
            if (locate_leaf_field<false>(p, end, t0, val_ptr, wt, dummy_f0)) [[likely]] {
              on_leaf(row, val_ptr, end, wt, out_val);
            } else {
              set_row_null(output, out_val, row);
            }
          }
          return;
        }
        for (idx_t row = 0; row < count; ++row) {
          if (!row_is_valid(blob_val, row)) {
            set_row_null(output, out_val, row);
            continue;
          }
          const auto bytes = string_t_bytes(blob_data[row]);
          const uint8_t* p = bytes.data();
          const uint8_t* const end = p + bytes.size();
          if (p < end && *p == 0x19u) {
            ++p;
            size_t f0_len = 0;
            if (!read_len_fast(p, end, f0_len)) [[unlikely]] {
              set_row_null(output, out_val, row);
              continue;
            }
            p += f0_len;
          }
          const uint8_t* val_ptr = nullptr;
          uint8_t wt = 0;
          bool dummy_f0 = false;
          if (locate_leaf_field(p, end, t0, val_ptr, wt, dummy_f0)) [[likely]] {
            on_leaf(row, val_ptr, end, wt, out_val);
          } else {
            set_row_null(output, out_val, row);
          }
        }
        return;
      }

      if (depth == 2) {
        const uint32_t t0 = parsed.nums[0];
        const uint32_t t1 = parsed.nums[1];
        if (no_nulls) [[likely]] {
          for (idx_t row = 0; row < count; ++row) {
            const auto bytes = string_t_bytes(blob_data[row]);
            const uint8_t* p = bytes.data();
            const uint8_t* const end = p + bytes.size();
            if (p < end && *p == 0x19u) {
              ++p;
              size_t f0_len = 0;
              if (!read_len_fast(p, end, f0_len)) [[unlikely]] {
                set_row_null(output, out_val, row);
                continue;
              }
              p += f0_len;
            }
            const uint8_t* sub_ptr = nullptr;
            const uint8_t* sub_end = nullptr;
            bool dummy_f0 = false;
            const int d = descend_single_submsg<false>(p, end, t0, sub_ptr, sub_end, dummy_f0);
            if (d == 1) [[likely]] {
              const uint8_t* val_ptr = nullptr;
              uint8_t wt = 0;
              if (locate_leaf_field<false>(sub_ptr, sub_end, t1, val_ptr, wt, dummy_f0))
                  [[likely]] {
                on_leaf(row, val_ptr, sub_end, wt, out_val);
              } else {
                set_row_null(output, out_val, row);
              }
            } else if (d == 2) [[unlikely]] {
              const ResolvedField rf = resolve_numeric_path(bytes, parsed.nums.data(), 2);
              if (rf.found) {
                on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(),
                        rf.wire_type, out_val);
              } else {
                set_row_null(output, out_val, row);
              }
            } else {
              set_row_null(output, out_val, row);
            }
          }
          return;
        }
        for (idx_t row = 0; row < count; ++row) {
          if (!row_is_valid(blob_val, row)) {
            set_row_null(output, out_val, row);
            continue;
          }
          const auto bytes = string_t_bytes(blob_data[row]);
          const uint8_t* p = bytes.data();
          const uint8_t* const end = p + bytes.size();
          if (p < end && *p == 0x19u) {
            ++p;
            size_t f0_len = 0;
            if (!read_len_fast(p, end, f0_len)) [[unlikely]] {
              set_row_null(output, out_val, row);
              continue;
            }
            p += f0_len;
          }
          const uint8_t* sub_ptr = nullptr;
          const uint8_t* sub_end = nullptr;
          bool dummy_f0 = false;
          const int d = descend_single_submsg(p, end, t0, sub_ptr, sub_end, dummy_f0);
          if (d == 1) [[likely]] {
            const uint8_t* val_ptr = nullptr;
            uint8_t wt = 0;
            if (locate_leaf_field(sub_ptr, sub_end, t1, val_ptr, wt, dummy_f0)) [[likely]] {
              on_leaf(row, val_ptr, sub_end, wt, out_val);
            } else {
              set_row_null(output, out_val, row);
            }
          } else if (d == 2) [[unlikely]] {
            const ResolvedField rf = resolve_numeric_path(bytes, parsed.nums.data(), 2);
            if (rf.found) {
              on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(),
                      rf.wire_type, out_val);
            } else {
              set_row_null(output, out_val, row);
            }
          } else {
            set_row_null(output, out_val, row);
          }
        }
        return;
      }

      // Depth >= 3 numeric path
      for (idx_t row = 0; row < count; ++row) {
        if (!no_nulls && !row_is_valid(blob_val, row)) {
          set_row_null(output, out_val, row);
          continue;
        }
        const auto bytes = string_t_bytes(blob_data[row]);
        const uint8_t* p = bytes.data();
        const uint8_t* const end = p + bytes.size();
        if (p < end && *p == 0x19u) {
          ++p;
          size_t f0_len = 0;
          if (!read_len_fast(p, end, f0_len)) [[unlikely]] {
            set_row_null(output, out_val, row);
            continue;
          }
          p += f0_len;
        }
        FastLeaf leaf{};
        bool dummy_f0 = false;
        const int r =
            resolve_numeric_fast_slice(p, end, parsed.nums.data(), depth, leaf, dummy_f0);
        if (r == 1) [[likely]] {
          on_leaf(row, leaf.val_ptr, leaf.val_end, leaf.wire_type, out_val);
        } else if (r == 2) [[unlikely]] {
          const ResolvedField rf = resolve_numeric_path(bytes, parsed.nums.data(), depth);
          if (rf.found) {
            on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(),
                    rf.wire_type, out_val);
          } else {
            set_row_null(output, out_val, row);
          }
        } else {
          set_row_null(output, out_val, row);
        }
      }
      return;
    }

    // Named or mixed constant path: thread-local Field #0 Schema-to-Numeric-Path Cache!
    Field0PathCache& f0_cache = get_field0_cache();
    const Field0CacheEntry* active = f0_cache.match_mru_path(path_sv);
    const size_t depth = parsed.depth;
    const bool no_nulls = (blob_val == nullptr);

    if (depth == 2 && no_nulls) [[likely]] {
      for (idx_t row = 0; row < count; ++row) {
        const auto bytes = string_t_bytes(blob_data[row]);
        const uint8_t* const pkt_ptr = bytes.data();
        const uint8_t* const pkt_end = pkt_ptr + bytes.size();

        if (pkt_ptr < pkt_end && *pkt_ptr == 0x19u) [[likely]] {
          const uint8_t* f0_p = pkt_ptr + 1;
          size_t f0_len = 0;
          if (read_len_fast(f0_p, pkt_end, f0_len)) [[likely]] {
            const uint8_t* const f0_end = f0_p + f0_len;
            const Field0CacheEntry* entry = active;
            if (!entry || entry->f0_len != f0_len ||
                !bytes_equal_fast(entry->f0_bytes.data(), f0_p, f0_len)) [[unlikely]] {
              entry = f0_cache.lookup_or_insert(path_sv, parsed, f0_p, f0_len);
              if (entry) active = entry;
            }
            if (entry && entry->resolved) [[likely]] {
              const uint8_t* sub_ptr = nullptr;
              const uint8_t* sub_end = nullptr;
              bool saw_f0 = false;
              const int d = descend_single_submsg<true>(f0_end, pkt_end, entry->nums[0], sub_ptr,
                                                        sub_end, saw_f0);
              if (!saw_f0) [[likely]] {
                if (d == 1) [[likely]] {
                  const uint8_t* val_ptr = nullptr;
                  uint8_t wt = 0;
                  const bool ok =
                      locate_leaf_field<true>(sub_ptr, sub_end, entry->nums[1], val_ptr, wt, saw_f0);
                  if (!saw_f0) [[likely]] {
                    if (ok) [[likely]] {
                      on_leaf(row, val_ptr, sub_end, wt, out_val);
                    } else {
                      set_row_null(output, out_val, row);
                    }
                    continue;
                  }
                } else if (d == 0) {
                  set_row_null(output, out_val, row);
                  continue;
                }
              }
            }
          }
        }

        const ResolvedField rf = resolve_named_path(bytes, parsed);
        if (rf.found) {
          on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
                  out_val);
        } else {
          set_row_null(output, out_val, row);
        }
      }
      return;
    }

    for (idx_t row = 0; row < count; ++row) {
      if (!no_nulls && !row_is_valid(blob_val, row)) {
        set_row_null(output, out_val, row);
        continue;
      }
      const auto bytes = string_t_bytes(blob_data[row]);
      const uint8_t* const pkt_ptr = bytes.data();
      const uint8_t* const pkt_end = pkt_ptr + bytes.size();

      if (pkt_ptr < pkt_end && *pkt_ptr == 0x19u) [[likely]] {
        const uint8_t* f0_p = pkt_ptr + 1;
        size_t f0_len = 0;
        if (read_len_fast(f0_p, pkt_end, f0_len)) [[likely]] {
          const uint8_t* const f0_end = f0_p + f0_len;
          const Field0CacheEntry* entry = active;
          if (!entry || entry->f0_len != f0_len ||
              !bytes_equal_fast(entry->f0_bytes.data(), f0_p, f0_len)) [[unlikely]] {
            entry = f0_cache.lookup_or_insert(path_sv, parsed, f0_p, f0_len);
            if (entry) active = entry;
          }
          if (entry && entry->resolved) [[likely]] {
            FastLeaf leaf{};
            bool saw_f0 = false;
            const int r = resolve_numeric_fast_slice(f0_end, pkt_end, entry->nums.data(), depth,
                                                     leaf, saw_f0);
            if (!saw_f0) [[likely]] {
              if (r == 1) [[likely]] {
                on_leaf(row, leaf.val_ptr, leaf.val_end, leaf.wire_type, out_val);
                continue;
              }
              if (r == 0) {
                set_row_null(output, out_val, row);
                continue;
              }
            }
          }
        }
      }

      // Fallback for non-leading Field #0, extra/inline Field #0, multi-segment submsg, or miss
      const ResolvedField rf = resolve_named_path(bytes, parsed);
      if (rf.found) {
        on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
                out_val);
      } else {
        set_row_null(output, out_val, row);
      }
    }
    return;
  }

  // Variable or nullable path column fallback (still uses zero-copy PathCache + Field0PathCache)
  PathCache path_cache{};
  Field0PathCache& f0_cache = get_field0_cache();
  const Field0CacheEntry* active = nullptr;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const std::string_view path_sv = string_t_view(path_data[row]);
    const ParsedPath& parsed = path_cache.resolve(path_sv);
    const ResolvedField rf =
        resolve_path_cached(string_t_bytes(blob_data[row]), path_sv, parsed, f0_cache, active);
    if (rf.found) {
      on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
              out_val);
    } else {
      set_row_null(output, out_val, row);
    }
  }
}

// ---------------------------------------------------------------------------
// Generic High-Performance Chunk Dispatcher for 3-Arg External-Schema Getters
// (payload BLOB, path VARCHAR, schema BLOB) with special NULL handling.
// ---------------------------------------------------------------------------
template <typename LeafFn>
inline void execute_leaf_getter_3arg(duckdb_data_chunk input,
                                     duckdb_vector output,
                                     LeafFn&& on_leaf) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  if (count == 0) return;

  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  duckdb_vector schema_vec = duckdb_data_chunk_get_vector(input, 2);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const auto* schema_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(schema_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  const uint64_t* schema_val = duckdb_vector_get_validity(schema_vec);
  uint64_t* out_val = nullptr;

  // All-NULL external schema chunk -> delegate directly to 2-arg fast path.
  if (all_rows_null(schema_val, count)) {
    execute_leaf_getter(input, output, std::forward<LeafFn>(on_leaf));
    return;
  }

  if (is_const_string_vector(path_data, path_val, count)) [[likely]] {
    const std::string_view path_sv = string_t_view(path_data[0]);
    const ParsedPath parsed = parse_path(path_sv);
    if (!parsed.valid) [[unlikely]] {
      set_all_rows_null(output, count);
      return;
    }

    // Ultra-fast path: constant/dictionary-compressed external `schema` column across chunk!
    if (is_const_string_vector(schema_data, schema_val, count)) [[likely]] {
      const auto schema_bytes = string_t_bytes(schema_data[0]);
      if (schema_bytes.empty()) {
        execute_leaf_getter(input, output, std::forward<LeafFn>(on_leaf));
        return;
      }

      Field0PathCache& f0_cache = get_field0_cache();
      const Field0CacheEntry* entry = nullptr;
      std::shared_ptr<omnibuf::SchemaMeta> ext_meta;
      std::array<uint32_t, kMaxPathDepth> resolved_nums{};
      bool all_resolved = false;

      const uint8_t* f0_p = nullptr;
      size_t f0_len = 0;
      if (extract_single_field0_body(schema_bytes, f0_p, f0_len)) [[likely]] {
        entry = f0_cache.match_mru_path(path_sv);
        if (!entry || entry->f0_len != f0_len ||
            !bytes_equal_fast(entry->f0_bytes.data(), f0_p, f0_len)) [[unlikely]] {
          entry = f0_cache.lookup_or_insert(path_sv, parsed, f0_p, f0_len);
        }
      }
      if (entry) [[likely]] {
        all_resolved = entry->resolved;
        resolved_nums = entry->nums;
      } else {
        if (!decode_external_schema(schema_bytes, ext_meta)) {
          set_all_rows_null(output, count);
          return;
        }
        all_resolved = resolve_parsed_path_against_meta(parsed, ext_meta.get(), resolved_nums);
      }

      // Numeric path with validated constant external schema -> pure numeric hopper.
      if (parsed.all_numeric) {
        execute_leaf_getter(input, output, std::forward<LeafFn>(on_leaf));
        return;
      }

      const size_t depth = parsed.depth;
      const bool no_nulls = (blob_val == nullptr);

      if (all_resolved) [[likely]] {
        if (depth == 1 && no_nulls) {
          const uint32_t t0 = resolved_nums[0];
          for (idx_t row = 0; row < count; ++row) {
            const auto bytes = string_t_bytes(blob_data[row]);
            const uint8_t* const pkt_ptr = bytes.data();
            const uint8_t* const pkt_end = pkt_ptr + bytes.size();
            const uint8_t* val_ptr = nullptr;
            uint8_t wt = 0;
            bool saw_f0 = false;
            const bool ok = locate_leaf_field<true>(pkt_ptr, pkt_end, t0, val_ptr, wt, saw_f0);
            if (!saw_f0) [[likely]] {
              if (ok) [[likely]] {
                on_leaf(row, val_ptr, pkt_end, wt, out_val);
              } else {
                set_row_null(output, out_val, row);
              }
              continue;
            }
            if (!ext_meta) {
              (void)decode_external_schema(schema_bytes, ext_meta);
            }
            const ResolvedField rf = resolve_named_path(bytes, parsed, ext_meta);
            if (rf.found) {
              on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(),
                      rf.wire_type, out_val);
            } else {
              set_row_null(output, out_val, row);
            }
          }
          return;
        }

        if (depth == 2 && no_nulls) [[likely]] {
          const uint32_t t0 = resolved_nums[0];
          const uint32_t t1 = resolved_nums[1];
          for (idx_t row = 0; row < count; ++row) {
            const auto bytes = string_t_bytes(blob_data[row]);
            const uint8_t* const pkt_ptr = bytes.data();
            const uint8_t* const pkt_end = pkt_ptr + bytes.size();
            const uint8_t* sub_ptr = nullptr;
            const uint8_t* sub_end = nullptr;
            bool saw_f0 = false;
            const int d = descend_single_submsg<true>(pkt_ptr, pkt_end, t0, sub_ptr, sub_end,
                                                      saw_f0);
            if (!saw_f0) [[likely]] {
              if (d == 1) [[likely]] {
                const uint8_t* val_ptr = nullptr;
                uint8_t wt = 0;
                const bool ok =
                    locate_leaf_field<true>(sub_ptr, sub_end, t1, val_ptr, wt, saw_f0);
                if (!saw_f0) [[likely]] {
                  if (ok) [[likely]] {
                    on_leaf(row, val_ptr, sub_end, wt, out_val);
                  } else {
                    set_row_null(output, out_val, row);
                  }
                  continue;
                }
              } else if (d == 0) {
                set_row_null(output, out_val, row);
                continue;
              }
            }
            if (!ext_meta) {
              (void)decode_external_schema(schema_bytes, ext_meta);
            }
            const ResolvedField rf = resolve_named_path(bytes, parsed, ext_meta);
            if (rf.found) {
              on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(),
                      rf.wire_type, out_val);
            } else {
              set_row_null(output, out_val, row);
            }
          }
          return;
        }

        // General depth or nullable blob column with constant external schema.
        for (idx_t row = 0; row < count; ++row) {
          if (!no_nulls && !row_is_valid(blob_val, row)) {
            set_row_null(output, out_val, row);
            continue;
          }
          const auto bytes = string_t_bytes(blob_data[row]);
          const uint8_t* const pkt_ptr = bytes.data();
          const uint8_t* const pkt_end = pkt_ptr + bytes.size();
          FastLeaf leaf{};
          bool saw_f0 = false;
          const int r = resolve_numeric_fast_slice(pkt_ptr, pkt_end, resolved_nums.data(), depth,
                                                   leaf, saw_f0);
          if (!saw_f0) [[likely]] {
            if (r == 1) [[likely]] {
              on_leaf(row, leaf.val_ptr, leaf.val_end, leaf.wire_type, out_val);
              continue;
            }
            if (r == 0) {
              set_row_null(output, out_val, row);
              continue;
            }
          }
          if (!ext_meta) {
            (void)decode_external_schema(schema_bytes, ext_meta);
          }
          const ResolvedField rf = resolve_named_path(bytes, parsed, ext_meta);
          if (rf.found) {
            on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(),
                    rf.wire_type, out_val);
          } else {
            set_row_null(output, out_val, row);
          }
        }
        return;
      }

      // Path not fully resolved in external schema alone (could still resolve via inline Field #0).
      if (!ext_meta) {
        (void)decode_external_schema(schema_bytes, ext_meta);
      }
      for (idx_t row = 0; row < count; ++row) {
        if (!no_nulls && !row_is_valid(blob_val, row)) {
          set_row_null(output, out_val, row);
          continue;
        }
        const ResolvedField rf = resolve_named_path(string_t_bytes(blob_data[row]), parsed,
                                                    ext_meta);
        if (rf.found) {
          on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
                  out_val);
        } else {
          set_row_null(output, out_val, row);
        }
      }
      return;
    }

    // Constant path + variable or nullable external schema column:
    // Use 16-byte raw duckdb_string_t equality against previous row + Field0PathCache MRU hit!
    Field0PathCache& f0_cache = get_field0_cache();
    const Field0CacheEntry* active = f0_cache.match_mru_path(path_sv);
    bool has_prev = false;
    duckdb_string_t prev_st{};
    bool prev_valid = false;
    bool prev_empty = false;
    bool prev_resolved = false;
    std::array<uint32_t, kMaxPathDepth> prev_nums{};
    std::shared_ptr<omnibuf::SchemaMeta> prev_ext_meta;
    const size_t depth = parsed.depth;

    for (idx_t row = 0; row < count; ++row) {
      if (!row_is_valid(blob_val, row)) {
        set_row_null(output, out_val, row);
        continue;
      }
      const auto bytes = string_t_bytes(blob_data[row]);
      if (!row_is_valid(schema_val, row)) {
        // NULL schema -> graceful 2-arg fallback
        const ResolvedField rf = resolve_path_cached(bytes, path_sv, parsed, f0_cache, active);
        if (rf.found) {
          on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
                  out_val);
        } else {
          set_row_null(output, out_val, row);
        }
        continue;
      }

      if (!has_prev || !same_string_t(schema_data[row], prev_st)) {
        prev_st = schema_data[row];
        has_prev = true;
        prev_ext_meta.reset();
        const auto sb = string_t_bytes(prev_st);
        if (sb.empty()) {
          prev_valid = true;
          prev_empty = true;
          prev_resolved = false;
        } else {
          prev_empty = false;
          const Field0CacheEntry* entry = nullptr;
          const uint8_t* f0_p = nullptr;
          size_t f0_len = 0;
          if (extract_single_field0_body(sb, f0_p, f0_len)) [[likely]] {
            entry = active;
            if (!entry || entry->f0_len != f0_len || entry->path_len != path_sv.size() ||
                (path_sv.size() > 0 &&
                 std::memcmp(entry->path_bytes.data(), path_sv.data(), path_sv.size()) != 0) ||
                !bytes_equal_fast(entry->f0_bytes.data(), f0_p, f0_len)) [[unlikely]] {
              entry = f0_cache.lookup_or_insert(path_sv, parsed, f0_p, f0_len);
            }
          }
          if (entry) [[likely]] {
            active = entry;
            prev_valid = true;
            prev_resolved = entry->resolved;
            prev_nums = entry->nums;
          } else if (decode_external_schema(sb, prev_ext_meta)) {
            prev_valid = true;
            prev_resolved =
                resolve_parsed_path_against_meta(parsed, prev_ext_meta.get(), prev_nums);
          } else {
            prev_valid = false;
            prev_resolved = false;
          }
        }
      }

      if (!prev_valid) {
        set_row_null(output, out_val, row);
        continue;
      }
      if (prev_empty) {
        const ResolvedField rf = resolve_path_cached(bytes, path_sv, parsed, f0_cache, active);
        if (rf.found) {
          on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
                  out_val);
        } else {
          set_row_null(output, out_val, row);
        }
        continue;
      }
      if (parsed.all_numeric) {
        const uint8_t* p = bytes.data();
        const uint8_t* const end = p + bytes.size();
        if (p < end && *p == 0x19u) {
          ++p;
          size_t f0_len = 0;
          if (!read_len_fast(p, end, f0_len)) [[unlikely]] {
            set_row_null(output, out_val, row);
            continue;
          }
          p += f0_len;
        }
        FastLeaf leaf{};
        bool dummy_f0 = false;
        const int r = resolve_numeric_fast_slice(p, end, parsed.nums.data(), depth, leaf, dummy_f0);
        if (r == 1) [[likely]] {
          on_leaf(row, leaf.val_ptr, leaf.val_end, leaf.wire_type, out_val);
        } else if (r == 2) [[unlikely]] {
          const ResolvedField rf = resolve_numeric_path(bytes, parsed.nums.data(), depth);
          if (rf.found) {
            on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(),
                    rf.wire_type, out_val);
          } else {
            set_row_null(output, out_val, row);
          }
        } else {
          set_row_null(output, out_val, row);
        }
        continue;
      }

      if (prev_resolved) [[likely]] {
        const uint8_t* const pkt_ptr = bytes.data();
        const uint8_t* const pkt_end = pkt_ptr + bytes.size();
        FastLeaf leaf{};
        bool saw_f0 = false;
        const int r =
            resolve_numeric_fast_slice(pkt_ptr, pkt_end, prev_nums.data(), depth, leaf, saw_f0);
        if (!saw_f0) [[likely]] {
          if (r == 1) [[likely]] {
            on_leaf(row, leaf.val_ptr, leaf.val_end, leaf.wire_type, out_val);
            continue;
          }
          if (r == 0) {
            set_row_null(output, out_val, row);
            continue;
          }
        }
      }

      if (!prev_ext_meta) {
        (void)decode_external_schema(string_t_bytes(prev_st), prev_ext_meta);
      }
      const ResolvedField rf = resolve_named_path(bytes, parsed, prev_ext_meta);
      if (rf.found) {
        on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
                out_val);
      } else {
        set_row_null(output, out_val, row);
      }
    }
    return;
  }

  // Variable or nullable path column with 3-arg schema
  PathCache path_cache{};
  Field0PathCache& f0_cache = get_field0_cache();
  const Field0CacheEntry* active = nullptr;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const bool has_schema = row_is_valid(schema_val, row);
    const auto sb = has_schema ? string_t_bytes(schema_data[row]) : std::span<const uint8_t>{};
    const std::string_view path_sv = string_t_view(path_data[row]);
    const ParsedPath& parsed = path_cache.resolve(path_sv);
    const ResolvedField rf = resolve_path_cached_with_schema(
        string_t_bytes(blob_data[row]), path_sv, parsed, has_schema, sb, f0_cache, active);
    if (rf.found) {
      on_leaf(row, rf.val_slice.data(), rf.val_slice.data() + rf.val_slice.size(), rf.wire_type,
              out_val);
    } else {
      set_row_null(output, out_val, row);
    }
  }
}

template <bool HasSchema, typename LeafFn>
inline void dispatch_leaf_getter(duckdb_data_chunk input, duckdb_vector output, LeafFn&& on_leaf) {
  if constexpr (HasSchema) {
    execute_leaf_getter_3arg(input, output, std::forward<LeafFn>(on_leaf));
  } else {
    execute_leaf_getter(input, output, std::forward<LeafFn>(on_leaf));
  }
}

// ---------------------------------------------------------------------------
// omnibuf_valid(BLOB) -> BOOLEAN
// ---------------------------------------------------------------------------
inline void fn_omnibuf_valid(duckdb_function_info /*info*/,
                             duckdb_data_chunk input,
                             duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector in_vec = duckdb_data_chunk_get_vector(input, 0);
  const auto* in_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(in_vec));
  const uint64_t* in_val = duckdb_vector_get_validity(in_vec);
  auto* out_data = static_cast<bool*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(in_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto bytes = string_t_bytes(in_data[row]);
    auto vr = omnibuf::validate_message_bytes(bytes, 0);
    out_data[row] = vr.ok();
  }
}

// ---------------------------------------------------------------------------
// omnibuf_to_json(BLOB) -> VARCHAR
// omnibuf_to_json(BLOB, BLOB) -> VARCHAR
// ---------------------------------------------------------------------------
inline void fn_omnibuf_to_json(duckdb_function_info /*info*/,
                               duckdb_data_chunk input,
                               duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector in_vec = duckdb_data_chunk_get_vector(input, 0);
  const auto* in_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(in_vec));
  const uint64_t* in_val = duckdb_vector_get_validity(in_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(in_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto bytes = string_t_bytes(in_data[row]);
    auto res = omnibuf::decode_blind_json(bytes);
    if (!res) {
      set_row_null(output, out_val, row);
      continue;
    }
    assign_vector_bytes_fast(output, out_data, row, res.value().data(), res.value().size());
  }
}

inline void fn_omnibuf_to_json_2(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector schema_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* schema_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(schema_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* schema_val = duckdb_vector_get_validity(schema_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  bool has_prev_schema = false;
  duckdb_string_t prev_schema_st{};
  std::vector<uint8_t> prev_schema_bytes;
  bool prev_schema_valid = false;
  std::shared_ptr<const omnibuf::detail::BlindSchema> prev_blind_schema;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto payload_bytes = string_t_bytes(blob_data[row]);
    const bool has_schema = row_is_valid(schema_val, row);
    const auto schema_bytes =
        has_schema ? string_t_bytes(schema_data[row]) : std::span<const uint8_t>{};

    if (!has_schema || schema_bytes.empty()) {
      auto res = omnibuf::decode_blind_json(payload_bytes);
      if (!res) {
        set_row_null(output, out_val, row);
        continue;
      }
      assign_vector_bytes_fast(output, out_data, row, res.value().data(), res.value().size());
      continue;
    }

    if (!has_prev_schema || !same_string_t(schema_data[row], prev_schema_st)) {
      prev_schema_st = schema_data[row];
      has_prev_schema = true;
      if (prev_schema_bytes.size() != schema_bytes.size() ||
          !bytes_equal_fast(prev_schema_bytes.data(), schema_bytes.data(), schema_bytes.size())) {
        prev_schema_bytes.assign(schema_bytes.begin(), schema_bytes.end());
        std::shared_ptr<omnibuf::SchemaMeta> ext_meta;
        if (decode_external_schema(schema_bytes, ext_meta)) {
          auto bs = std::make_shared<omnibuf::detail::BlindSchema>();
          bs->local = std::move(ext_meta);
          prev_blind_schema = std::move(bs);
          prev_schema_valid = true;
        } else {
          prev_blind_schema.reset();
          prev_schema_valid = false;
        }
      }
    }

    if (!prev_schema_valid) {
      set_row_null(output, out_val, row);
      continue;
    }

    omnibuf::DecodeState state{};
    auto obj = omnibuf::detail::decode_blind_with_schema(payload_bytes, prev_blind_schema, 0,
                                                         state);
    if (!obj) {
      set_row_null(output, out_val, row);
      continue;
    }
    auto json_res = omnibuf::stringify_blind_json(obj.value());
    if (!json_res) {
      set_row_null(output, out_val, row);
      continue;
    }
    assign_vector_bytes_fast(output, out_data, row, json_res.value().data(),
                             json_res.value().size());
  }
}

// ---------------------------------------------------------------------------
// Schema-splitting functions for compact split-metadata storage:
//   omnibuf_extract_schema(BLOB) -> BLOB
//   omnibuf_strip_schema(BLOB) -> BLOB
//   omnibuf_attach_schema(BLOB, BLOB) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_extract_schema(duckdb_function_info /*info*/,
                                      duckdb_data_chunk input,
                                      duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector in_vec = duckdb_data_chunk_get_vector(input, 0);
  const auto* in_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(in_vec));
  const uint64_t* in_val = duckdb_vector_get_validity(in_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  std::span<const uint8_t> slice{};
  std::vector<uint8_t> scratch;
  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(in_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    if (!extract_schema_bytes(string_t_bytes(in_data[row]), slice, scratch)) {
      set_row_null(output, out_val, row);
      continue;
    }
    if (!scratch.empty()) {
      assign_vector_bytes_fast(output, out_data, row, scratch.data(), scratch.size());
    } else {
      assign_vector_bytes_fast(output, out_data, row, slice.data(), slice.size());
    }
  }
}

inline void fn_omnibuf_strip_schema(duckdb_function_info /*info*/,
                                    duckdb_data_chunk input,
                                    duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector in_vec = duckdb_data_chunk_get_vector(input, 0);
  const auto* in_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(in_vec));
  const uint64_t* in_val = duckdb_vector_get_validity(in_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  std::span<const uint8_t> slice{};
  std::vector<uint8_t> scratch;
  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(in_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    if (!strip_schema_bytes(string_t_bytes(in_data[row]), slice, scratch)) {
      set_row_null(output, out_val, row);
      continue;
    }
    if (!scratch.empty()) {
      assign_vector_bytes_fast(output, out_data, row, scratch.data(), scratch.size());
    } else {
      assign_vector_bytes_fast(output, out_data, row, slice.data(), slice.size());
    }
  }
}

inline void fn_omnibuf_attach_schema(duckdb_function_info /*info*/,
                                     duckdb_data_chunk input,
                                     duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector schema_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* schema_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(schema_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* schema_val = duckdb_vector_get_validity(schema_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  bool has_prev_schema = false;
  duckdb_string_t prev_schema_st{};
  bool prev_schema_valid = false;
  std::span<const uint8_t> stripped_slice{};
  std::vector<uint8_t> stripped_buf;
  std::vector<uint8_t> attached_buf;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto payload_bytes = string_t_bytes(blob_data[row]);
    const bool has_schema = row_is_valid(schema_val, row);
    const auto schema_bytes =
        has_schema ? string_t_bytes(schema_data[row]) : std::span<const uint8_t>{};

    if (!has_schema || schema_bytes.empty()) {
      auto vr = omnibuf::validate_message_bytes(payload_bytes, 0);
      if (!vr.ok()) {
        set_row_null(output, out_val, row);
        continue;
      }
      assign_vector_bytes_fast(output, out_data, row, payload_bytes.data(), payload_bytes.size());
      continue;
    }

    if (!has_prev_schema || !same_string_t(schema_data[row], prev_schema_st)) {
      prev_schema_st = schema_data[row];
      has_prev_schema = true;
      std::shared_ptr<omnibuf::SchemaMeta> tmp_meta;
      prev_schema_valid = decode_external_schema(schema_bytes, tmp_meta);
    }
    if (!prev_schema_valid) {
      set_row_null(output, out_val, row);
      continue;
    }

    if (!strip_schema_bytes(payload_bytes, stripped_slice, stripped_buf)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const std::span<const uint8_t> stripped =
        !stripped_buf.empty() ? std::span<const uint8_t>(stripped_buf) : stripped_slice;

    attached_buf.clear();
    attached_buf.reserve(schema_bytes.size() + stripped.size());
    attached_buf.insert(attached_buf.end(), schema_bytes.begin(), schema_bytes.end());
    attached_buf.insert(attached_buf.end(), stripped.begin(), stripped.end());
    assign_vector_bytes_fast(output, out_data, row, attached_buf.data(), attached_buf.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_from_json(VARCHAR) -> BLOB
// omnibuf_from_json(VARCHAR, BOOLEAN) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_from_json_1(duckdb_function_info info,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector in_vec = duckdb_data_chunk_get_vector(input, 0);
  const auto* in_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(in_vec));
  const uint64_t* in_val = duckdb_vector_get_validity(in_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(in_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto sv = string_t_view(in_data[row]);
    auto enc = json_codec::encode_json_to_omnibuf(sv, true);
    if (!enc) {
      duckdb_scalar_function_set_error(info, enc.error().c_str());
      return;
    }
    assign_vector_bytes_fast(output, out_data, row, enc.value().data(), enc.value().size());
  }
}

inline void fn_omnibuf_from_json_2(duckdb_function_info info,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector json_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector f0_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* json_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(json_vec));
  const auto* f0_data = static_cast<const bool*>(duckdb_vector_get_data(f0_vec));
  const uint64_t* json_val = duckdb_vector_get_validity(json_vec);
  const uint64_t* f0_val = duckdb_vector_get_validity(f0_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(json_val, row) || !row_is_valid(f0_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto sv = string_t_view(json_data[row]);
    auto enc = json_codec::encode_json_to_omnibuf(sv, f0_data[row]);
    if (!enc) {
      duckdb_scalar_function_set_error(info, enc.error().c_str());
      return;
    }
    assign_vector_bytes_fast(output, out_data, row, enc.value().data(), enc.value().size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_schema(BLOB) -> VARCHAR
// ---------------------------------------------------------------------------
inline void fn_omnibuf_schema(duckdb_function_info /*info*/,
                              duckdb_data_chunk input,
                              duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector in_vec = duckdb_data_chunk_get_vector(input, 0);
  const auto* in_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(in_vec));
  const uint64_t* in_val = duckdb_vector_get_validity(in_vec);
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(in_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto bytes = string_t_bytes(in_data[row]);
    auto meta = omnibuf::read_field0_schema_meta(bytes);
    if (!meta) {
      set_row_null(output, out_val, row);
      continue;
    }
    const std::string json = schema_meta_to_json(*meta);
    assign_vector_bytes_fast(output, out_data, row, json.data(), json.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_uint(BLOB, VARCHAR [, BLOB]) -> UBIGINT
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_get_uint(duckdb_data_chunk input, duckdb_vector output) {
  auto* out_data = static_cast<uint64_t*>(duckdb_vector_get_data(output));
  dispatch_leaf_getter<HasSchema>(
      input, output,
      [output, out_data](idx_t row, const uint8_t* val_ptr, const uint8_t* val_end, uint8_t wt,
                         uint64_t*& out_val) {
        if (wt == omnibuf::WireUint) [[likely]] {
          uint64_t v = 0;
          if (!read_varint_raw(val_ptr, val_end, v)) [[unlikely]] {
            set_row_null(output, out_val, row);
          } else {
            out_data[row] = v;
          }
        } else if (wt == omnibuf::WireFixed32 && static_cast<size_t>(val_end - val_ptr) >= 4) {
          out_data[row] = static_cast<uint64_t>(omnibuf::read_u32_le(val_ptr));
        } else if (wt == omnibuf::WireFixed64 && static_cast<size_t>(val_end - val_ptr) >= 8) {
          out_data[row] = omnibuf::read_u64_le(val_ptr);
        } else {
          set_row_null(output, out_val, row);
        }
      });
}

inline void fn_omnibuf_get_uint(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  impl_omnibuf_get_uint<false>(input, output);
}

inline void fn_omnibuf_get_uint_3(duckdb_function_info /*info*/,
                                  duckdb_data_chunk input,
                                  duckdb_vector output) {
  impl_omnibuf_get_uint<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_int(BLOB, VARCHAR [, BLOB]) -> BIGINT
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_get_int(duckdb_data_chunk input, duckdb_vector output) {
  auto* out_data = static_cast<int64_t*>(duckdb_vector_get_data(output));
  dispatch_leaf_getter<HasSchema>(
      input, output,
      [output, out_data](idx_t row, const uint8_t* val_ptr, const uint8_t* val_end, uint8_t wt,
                         uint64_t*& out_val) {
        if (wt == omnibuf::WireSint) [[likely]] {
          uint64_t v = 0;
          if (!read_varint_raw(val_ptr, val_end, v)) [[unlikely]] {
            set_row_null(output, out_val, row);
          } else {
            out_data[row] = omnibuf::decode_zigzag(v);
          }
        } else if (wt == omnibuf::WireSfixed32 && static_cast<size_t>(val_end - val_ptr) >= 4) {
          out_data[row] =
              static_cast<int64_t>(static_cast<int32_t>(omnibuf::read_u32_le(val_ptr)));
        } else if (wt == omnibuf::WireSfixed64 && static_cast<size_t>(val_end - val_ptr) >= 8) {
          out_data[row] = static_cast<int64_t>(omnibuf::read_u64_le(val_ptr));
        } else {
          set_row_null(output, out_val, row);
        }
      });
}

inline void fn_omnibuf_get_int(duckdb_function_info /*info*/,
                               duckdb_data_chunk input,
                               duckdb_vector output) {
  impl_omnibuf_get_int<false>(input, output);
}

inline void fn_omnibuf_get_int_3(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  impl_omnibuf_get_int<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_float(BLOB, VARCHAR [, BLOB]) -> DOUBLE
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_get_float(duckdb_data_chunk input, duckdb_vector output) {
  auto* out_data = static_cast<double*>(duckdb_vector_get_data(output));
  dispatch_leaf_getter<HasSchema>(
      input, output,
      [output, out_data](idx_t row, const uint8_t* val_ptr, const uint8_t* val_end, uint8_t wt,
                         uint64_t*& out_val) {
        if (wt == omnibuf::WireFloat32 && static_cast<size_t>(val_end - val_ptr) >= 4) {
          out_data[row] =
              static_cast<double>(omnibuf::bits_to_float32(omnibuf::read_u32_le(val_ptr)));
        } else if (wt == omnibuf::WireFloat64 && static_cast<size_t>(val_end - val_ptr) >= 8) {
          out_data[row] = omnibuf::bits_to_float64(omnibuf::read_u64_le(val_ptr));
        } else {
          set_row_null(output, out_val, row);
        }
      });
}

inline void fn_omnibuf_get_float(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  impl_omnibuf_get_float<false>(input, output);
}

inline void fn_omnibuf_get_float_3(duckdb_function_info /*info*/,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  impl_omnibuf_get_float<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_text(BLOB, VARCHAR [, BLOB]) -> VARCHAR
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_get_text(duckdb_data_chunk input, duckdb_vector output) {
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  dispatch_leaf_getter<HasSchema>(
      input, output,
      [output, out_data](idx_t row, const uint8_t* val_ptr, const uint8_t* val_end, uint8_t wt,
                         uint64_t*& out_val) {
        if (wt != omnibuf::WireString) [[unlikely]] {
          set_row_null(output, out_val, row);
          return;
        }
        const uint8_t* sp = val_ptr;
        size_t slen = 0;
        if (!read_len_fast(sp, val_end, slen) ||
            !omnibuf::is_valid_utf8(std::span<const uint8_t>(sp, slen))) [[unlikely]] {
          set_row_null(output, out_val, row);
          return;
        }
        assign_vector_bytes_fast(output, out_data, row, sp, slen);
      });
}

inline void fn_omnibuf_get_text(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  impl_omnibuf_get_text<false>(input, output);
}

inline void fn_omnibuf_get_text_3(duckdb_function_info /*info*/,
                                  duckdb_data_chunk input,
                                  duckdb_vector output) {
  impl_omnibuf_get_text<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_bytes(BLOB, VARCHAR [, BLOB]) -> BLOB
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_get_bytes(duckdb_data_chunk input, duckdb_vector output) {
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  dispatch_leaf_getter<HasSchema>(
      input, output,
      [output, out_data](idx_t row, const uint8_t* val_ptr, const uint8_t* val_end, uint8_t wt,
                         uint64_t*& out_val) {
        if (wt != omnibuf::WireBytes) [[unlikely]] {
          set_row_null(output, out_val, row);
          return;
        }
        const uint8_t* bp = val_ptr;
        size_t blen = 0;
        if (!read_len_fast(bp, val_end, blen)) [[unlikely]] {
          set_row_null(output, out_val, row);
          return;
        }
        assign_vector_bytes_fast(output, out_data, row, bp, blen);
      });
}

inline void fn_omnibuf_get_bytes(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  impl_omnibuf_get_bytes<false>(input, output);
}

inline void fn_omnibuf_get_bytes_3(duckdb_function_info /*info*/,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  impl_omnibuf_get_bytes<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_bool(BLOB, VARCHAR [, BLOB]) -> BOOLEAN
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_get_bool(duckdb_data_chunk input, duckdb_vector output) {
  auto* out_data = static_cast<bool*>(duckdb_vector_get_data(output));
  dispatch_leaf_getter<HasSchema>(
      input, output,
      [output, out_data](idx_t row, const uint8_t* /*val_ptr*/, const uint8_t* /*val_end*/,
                         uint8_t wt, uint64_t*& out_val) {
        if (wt == omnibuf::WireBoolTrue) {
          out_data[row] = true;
        } else if (wt == omnibuf::WireBoolFalse) {
          out_data[row] = false;
        } else {
          set_row_null(output, out_val, row);
        }
      });
}

inline void fn_omnibuf_get_bool(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  impl_omnibuf_get_bool<false>(input, output);
}

inline void fn_omnibuf_get_bool_3(duckdb_function_info /*info*/,
                                  duckdb_data_chunk input,
                                  duckdb_vector output) {
  impl_omnibuf_get_bool<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_submsg(BLOB, VARCHAR [, BLOB]) -> BLOB
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_get_submsg(duckdb_data_chunk input, duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  if (count == 0) return;

  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);

  const duckdb_string_t* schema_data = nullptr;
  const uint64_t* schema_val = nullptr;
  if constexpr (HasSchema) {
    duckdb_vector schema_vec = duckdb_data_chunk_get_vector(input, 2);
    schema_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(schema_vec));
    schema_val = duckdb_vector_get_validity(schema_vec);
  }

  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;
  PathCache path_cache{};
  Field0PathCache& f0_cache = get_field0_cache();
  const Field0CacheEntry* active = nullptr;
  std::vector<uint8_t> merged;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const std::string_view path_sv = string_t_view(path_data[row]);
    const ParsedPath& parsed = path_cache.resolve(path_sv);
    ResolvedField rf{};
    if constexpr (HasSchema) {
      const bool has_schema = row_is_valid(schema_val, row);
      const auto sb = has_schema ? string_t_bytes(schema_data[row]) : std::span<const uint8_t>{};
      rf = resolve_path_cached_with_schema(string_t_bytes(blob_data[row]), path_sv, parsed,
                                           has_schema, sb, f0_cache, active);
    } else {
      rf = resolve_path_cached(string_t_bytes(blob_data[row]), path_sv, parsed, f0_cache, active);
    }
    if (!rf.found || rf.wire_type != omnibuf::WireSubMsg) {
      set_row_null(output, out_val, row);
      continue;
    }
    // Fast single-segment check before falling back to multi-segment concatenation.
    const uint8_t* sub_ptr = nullptr;
    const uint8_t* sub_end = nullptr;
    bool dummy_f0 = false;
    const int d = descend_single_submsg(rf.parent_msg.data(),
                                        rf.parent_msg.data() + rf.parent_msg.size(),
                                        rf.final_field_num, sub_ptr, sub_end, dummy_f0);
    if (d == 1) [[likely]] {
      assign_vector_bytes_fast(output, out_data, row, sub_ptr,
                               static_cast<size_t>(sub_end - sub_ptr));
      continue;
    }
    if (d == 0) {
      set_row_null(output, out_val, row);
      continue;
    }

    // Multi-segment WireSubMsg concatenation
    std::span<const uint8_t> single{};
    merged.clear();
    size_t seg_count = 0;
    size_t pos = 0;
    bool ok = true;
    while (true) {
      const auto res = omnibuf::next_container_field_fast(
          rf.parent_msg, pos, rf.final_field_num, omnibuf::WireSubMsg, 0);
      if (!res.valid) {
        ok = false;
        break;
      }
      if (!res.matched) break;
      if (seg_count == 0) {
        single = res.body;
        seg_count = 1;
      } else {
        if (seg_count == 1) {
          merged.assign(single.begin(), single.end());
        }
        merged.insert(merged.end(), res.body.begin(), res.body.end());
        ++seg_count;
      }
      pos = res.next_pos;
    }
    if (!ok || seg_count == 0) {
      set_row_null(output, out_val, row);
      continue;
    }
    if (seg_count == 1) {
      assign_vector_bytes_fast(output, out_data, row, single.data(), single.size());
    } else {
      assign_vector_bytes_fast(output, out_data, row, merged.data(), merged.size());
    }
  }
}

inline void fn_omnibuf_get_submsg(duckdb_function_info /*info*/,
                                  duckdb_data_chunk input,
                                  duckdb_vector output) {
  impl_omnibuf_get_submsg<false>(input, output);
}

inline void fn_omnibuf_get_submsg_3(duckdb_function_info /*info*/,
                                    duckdb_data_chunk input,
                                    duckdb_vector output) {
  impl_omnibuf_get_submsg<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_wire_type(BLOB, VARCHAR [, BLOB]) -> VARCHAR
// ---------------------------------------------------------------------------
template <bool HasSchema>
inline void impl_omnibuf_wire_type(duckdb_data_chunk input, duckdb_vector output) {
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  dispatch_leaf_getter<HasSchema>(
      input, output,
      [output, out_data](idx_t row, const uint8_t* /*val_ptr*/, const uint8_t* /*val_end*/,
                         uint8_t wt, uint64_t*& out_val) {
        const char* name = wire_type_name(wt);
        if (!name) [[unlikely]] {
          set_row_null(output, out_val, row);
          return;
        }
        assign_vector_bytes_fast(output, out_data, row, name, std::strlen(name));
      });
}

inline void fn_omnibuf_wire_type(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  impl_omnibuf_wire_type<false>(input, output);
}

inline void fn_omnibuf_wire_type_3(duckdb_function_info /*info*/,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  impl_omnibuf_wire_type<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_array_int(BLOB, VARCHAR [, BLOB]) -> BIGINT[]
// ---------------------------------------------------------------------------
inline bool decode_int_array_segment(std::span<const uint8_t> body, std::vector<int64_t>& dst) {
  const auto hdr = omnibuf::parse_array_header(body);
  if (!hdr.ok) return false;
  const uint8_t* const base = body.data();
  const size_t n = body.size();
  size_t p = hdr.pos;

  switch (hdr.elem_wt) {
    case omnibuf::WireSint: {
      dst.reserve(dst.size() + (hdr.count <= 4096u ? hdr.count : 4096u));
      for (size_t i = 0; i < hdr.count; ++i) {
        uint64_t v = 0;
        if (!omnibuf::read_varint_fast(base, n, p, v)) return false;
        dst.push_back(omnibuf::decode_zigzag(v));
      }
      return p == n;
    }
    case omnibuf::WireUint: {
      dst.reserve(dst.size() + (hdr.count <= 4096u ? hdr.count : 4096u));
      for (size_t i = 0; i < hdr.count; ++i) {
        uint64_t v = 0;
        if (!omnibuf::read_varint_fast(base, n, p, v)) return false;
        if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return false;
        dst.push_back(static_cast<int64_t>(v));
      }
      return p == n;
    }
    case omnibuf::WireSfixed32: {
      if (hdr.count > (n - p) / 4u || p + hdr.count * 4u != n) return false;
      dst.reserve(dst.size() + hdr.count);
      for (size_t i = 0; i < hdr.count; ++i) {
        const uint32_t bits = omnibuf::read_u32_le(base + p);
        p += 4;
        dst.push_back(static_cast<int64_t>(static_cast<int32_t>(bits)));
      }
      return true;
    }
    case omnibuf::WireFixed32: {
      if (hdr.count > (n - p) / 4u || p + hdr.count * 4u != n) return false;
      dst.reserve(dst.size() + hdr.count);
      for (size_t i = 0; i < hdr.count; ++i) {
        const uint32_t bits = omnibuf::read_u32_le(base + p);
        p += 4;
        dst.push_back(static_cast<int64_t>(bits));
      }
      return true;
    }
    case omnibuf::WireSfixed64: {
      if (hdr.count > (n - p) / 8u || p + hdr.count * 8u != n) return false;
      dst.reserve(dst.size() + hdr.count);
      for (size_t i = 0; i < hdr.count; ++i) {
        const uint64_t bits = omnibuf::read_u64_le(base + p);
        p += 8;
        dst.push_back(static_cast<int64_t>(bits));
      }
      return true;
    }
    case omnibuf::WireFixed64: {
      if (hdr.count > (n - p) / 8u || p + hdr.count * 8u != n) return false;
      dst.reserve(dst.size() + hdr.count);
      for (size_t i = 0; i < hdr.count; ++i) {
        const uint64_t bits = omnibuf::read_u64_le(base + p);
        p += 8;
        if (bits > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return false;
        dst.push_back(static_cast<int64_t>(bits));
      }
      return true;
    }
    default:
      return false;
  }
}

template <bool HasSchema>
inline void impl_omnibuf_get_array_int(duckdb_data_chunk input, duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);

  const duckdb_string_t* schema_data = nullptr;
  const uint64_t* schema_val = nullptr;
  if constexpr (HasSchema) {
    duckdb_vector schema_vec = duckdb_data_chunk_get_vector(input, 2);
    schema_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(schema_vec));
    schema_val = duckdb_vector_get_validity(schema_vec);
  }

  auto* entries = static_cast<duckdb_list_entry*>(duckdb_vector_get_data(output));
  duckdb_vector child_vec = duckdb_list_vector_get_child(output);
  uint64_t* out_val = nullptr;
  PathCache path_cache{};
  Field0PathCache& f0_cache = get_field0_cache();
  const Field0CacheEntry* active = nullptr;
  std::vector<int64_t> row_vals;
  idx_t total_children = 0;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }
    const std::string_view path_sv = string_t_view(path_data[row]);
    const ParsedPath& parsed = path_cache.resolve(path_sv);
    ResolvedField rf{};
    if constexpr (HasSchema) {
      const bool has_schema = row_is_valid(schema_val, row);
      const auto sb = has_schema ? string_t_bytes(schema_data[row]) : std::span<const uint8_t>{};
      rf = resolve_path_cached_with_schema(string_t_bytes(blob_data[row]), path_sv, parsed,
                                           has_schema, sb, f0_cache, active);
    } else {
      rf = resolve_path_cached(string_t_bytes(blob_data[row]), path_sv, parsed, f0_cache, active);
    }
    if (!rf.found || rf.wire_type != omnibuf::WireArray) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }

    row_vals.clear();
    size_t pos = 0;
    size_t segs = 0;
    bool ok = true;
    while (true) {
      const auto res = omnibuf::next_container_field_fast(
          rf.parent_msg, pos, rf.final_field_num, omnibuf::WireArray, 2);
      if (!res.valid) {
        ok = false;
        break;
      }
      if (!res.matched) break;
      if (!decode_int_array_segment(res.body, row_vals)) {
        ok = false;
        break;
      }
      ++segs;
      pos = res.next_pos;
    }
    if (!ok || segs == 0) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }

    const idx_t elem_count = static_cast<idx_t>(row_vals.size());
    duckdb_list_vector_reserve(output, total_children + elem_count);
    auto* child_data = static_cast<int64_t*>(duckdb_vector_get_data(child_vec));
    if (elem_count > 0) {
      std::memcpy(child_data + total_children, row_vals.data(),
                  static_cast<size_t>(elem_count) * sizeof(int64_t));
    }
    entries[row] = {total_children, elem_count};
    total_children += elem_count;
  }
  duckdb_list_vector_set_size(output, total_children);
}

inline void fn_omnibuf_get_array_int(duckdb_function_info /*info*/,
                                     duckdb_data_chunk input,
                                     duckdb_vector output) {
  impl_omnibuf_get_array_int<false>(input, output);
}

inline void fn_omnibuf_get_array_int_3(duckdb_function_info /*info*/,
                                       duckdb_data_chunk input,
                                       duckdb_vector output) {
  impl_omnibuf_get_array_int<true>(input, output);
}

// ---------------------------------------------------------------------------
// omnibuf_get_array_text(BLOB, VARCHAR [, BLOB]) -> VARCHAR[]
// ---------------------------------------------------------------------------
inline bool decode_text_array_segment(std::span<const uint8_t> body,
                                      std::vector<std::string_view>& dst) {
  const auto hdr = omnibuf::parse_array_header(body);
  if (!hdr.ok || hdr.elem_wt != omnibuf::WireString) return false;
  size_t p = hdr.pos;
  dst.reserve(dst.size() + (hdr.count <= 4096u ? hdr.count : 4096u));
  for (size_t i = 0; i < hdr.count; ++i) {
    const auto sr = omnibuf::read_str_slice_fast(body, p);
    if (!sr) return false;
    dst.emplace_back(reinterpret_cast<const char*>(sr.ptr), sr.len);
    p = sr.next_pos;
  }
  return p == body.size();
}

template <bool HasSchema>
inline void impl_omnibuf_get_array_text(duckdb_data_chunk input, duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);

  const duckdb_string_t* schema_data = nullptr;
  const uint64_t* schema_val = nullptr;
  if constexpr (HasSchema) {
    duckdb_vector schema_vec = duckdb_data_chunk_get_vector(input, 2);
    schema_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(schema_vec));
    schema_val = duckdb_vector_get_validity(schema_vec);
  }

  auto* entries = static_cast<duckdb_list_entry*>(duckdb_vector_get_data(output));
  duckdb_vector child_vec = duckdb_list_vector_get_child(output);
  uint64_t* out_val = nullptr;
  PathCache path_cache{};
  Field0PathCache& f0_cache = get_field0_cache();
  const Field0CacheEntry* active = nullptr;
  std::vector<std::string_view> row_strs;
  idx_t total_children = 0;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }
    const std::string_view path_sv = string_t_view(path_data[row]);
    const ParsedPath& parsed = path_cache.resolve(path_sv);
    ResolvedField rf{};
    if constexpr (HasSchema) {
      const bool has_schema = row_is_valid(schema_val, row);
      const auto sb = has_schema ? string_t_bytes(schema_data[row]) : std::span<const uint8_t>{};
      rf = resolve_path_cached_with_schema(string_t_bytes(blob_data[row]), path_sv, parsed,
                                           has_schema, sb, f0_cache, active);
    } else {
      rf = resolve_path_cached(string_t_bytes(blob_data[row]), path_sv, parsed, f0_cache, active);
    }
    if (!rf.found || rf.wire_type != omnibuf::WireArray) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }

    row_strs.clear();
    size_t pos = 0;
    size_t segs = 0;
    bool ok = true;
    while (true) {
      const auto res = omnibuf::next_container_field_fast(
          rf.parent_msg, pos, rf.final_field_num, omnibuf::WireArray, 2);
      if (!res.valid) {
        ok = false;
        break;
      }
      if (!res.matched) break;
      if (!decode_text_array_segment(res.body, row_strs)) {
        ok = false;
        break;
      }
      ++segs;
      pos = res.next_pos;
    }
    if (!ok || segs == 0) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }

    const idx_t elem_count = static_cast<idx_t>(row_strs.size());
    duckdb_list_vector_reserve(output, total_children + elem_count);
    auto* child_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(child_vec));
    for (idx_t k = 0; k < elem_count; ++k) {
      const auto sv = row_strs[static_cast<size_t>(k)];
      assign_vector_bytes_fast(child_vec, child_data, total_children + k, sv.data(), sv.size());
    }
    entries[row] = {total_children, elem_count};
    total_children += elem_count;
  }
  duckdb_list_vector_set_size(output, total_children);
}

inline void fn_omnibuf_get_array_text(duckdb_function_info /*info*/,
                                      duckdb_data_chunk input,
                                      duckdb_vector output) {
  impl_omnibuf_get_array_text<false>(input, output);
}

inline void fn_omnibuf_get_array_text_3(duckdb_function_info /*info*/,
                                        duckdb_data_chunk input,
                                        duckdb_vector output) {
  impl_omnibuf_get_array_text<true>(input, output);
}

}  // namespace omnibuf_duckdb
