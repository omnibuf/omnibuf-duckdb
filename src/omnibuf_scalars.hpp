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
// omnibuf_get_uint(BLOB, VARCHAR) -> UBIGINT
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_uint(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  auto* out_data = static_cast<uint64_t*>(duckdb_vector_get_data(output));
  execute_leaf_getter(input, output,
                      [output, out_data](idx_t row, const uint8_t* val_ptr, const uint8_t* val_end,
                                         uint8_t wt, uint64_t*& out_val) {
                        if (wt == omnibuf::WireUint) [[likely]] {
                          uint64_t v = 0;
                          if (!read_varint_raw(val_ptr, val_end, v)) [[unlikely]] {
                            set_row_null(output, out_val, row);
                          } else {
                            out_data[row] = v;
                          }
                        } else if (wt == omnibuf::WireFixed32 &&
                                   static_cast<size_t>(val_end - val_ptr) >= 4) {
                          out_data[row] = static_cast<uint64_t>(omnibuf::read_u32_le(val_ptr));
                        } else if (wt == omnibuf::WireFixed64 &&
                                   static_cast<size_t>(val_end - val_ptr) >= 8) {
                          out_data[row] = omnibuf::read_u64_le(val_ptr);
                        } else {
                          set_row_null(output, out_val, row);
                        }
                      });
}

// ---------------------------------------------------------------------------
// omnibuf_get_int(BLOB, VARCHAR) -> BIGINT
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_int(duckdb_function_info /*info*/,
                               duckdb_data_chunk input,
                               duckdb_vector output) {
  auto* out_data = static_cast<int64_t*>(duckdb_vector_get_data(output));
  execute_leaf_getter(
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

// ---------------------------------------------------------------------------
// omnibuf_get_float(BLOB, VARCHAR) -> DOUBLE
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_float(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  auto* out_data = static_cast<double*>(duckdb_vector_get_data(output));
  execute_leaf_getter(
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

// ---------------------------------------------------------------------------
// omnibuf_get_text(BLOB, VARCHAR) -> VARCHAR
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_text(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  execute_leaf_getter(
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

// ---------------------------------------------------------------------------
// omnibuf_get_bytes(BLOB, VARCHAR) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_bytes(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  execute_leaf_getter(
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

// ---------------------------------------------------------------------------
// omnibuf_get_bool(BLOB, VARCHAR) -> BOOLEAN
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_bool(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  auto* out_data = static_cast<bool*>(duckdb_vector_get_data(output));
  execute_leaf_getter(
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

// ---------------------------------------------------------------------------
// omnibuf_get_submsg(BLOB, VARCHAR) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_submsg(duckdb_function_info /*info*/,
                                  duckdb_data_chunk input,
                                  duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  if (count == 0) return;

  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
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
    const ResolvedField rf =
        resolve_path_cached(string_t_bytes(blob_data[row]), path_sv, parsed, f0_cache, active);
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

// ---------------------------------------------------------------------------
// omnibuf_wire_type(BLOB, VARCHAR) -> VARCHAR
// ---------------------------------------------------------------------------
inline void fn_omnibuf_wire_type(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  auto* out_data = static_cast<duckdb_string_t*>(duckdb_vector_get_data(output));
  execute_leaf_getter(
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

// ---------------------------------------------------------------------------
// omnibuf_get_array_int(BLOB, VARCHAR) -> BIGINT[]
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

inline void fn_omnibuf_get_array_int(duckdb_function_info /*info*/,
                                     duckdb_data_chunk input,
                                     duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);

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
    const ResolvedField rf =
        resolve_path_cached(string_t_bytes(blob_data[row]), path_sv, parsed, f0_cache, active);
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

// ---------------------------------------------------------------------------
// omnibuf_get_array_text(BLOB, VARCHAR) -> VARCHAR[]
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

inline void fn_omnibuf_get_array_text(duckdb_function_info /*info*/,
                                      duckdb_data_chunk input,
                                      duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);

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
    const ResolvedField rf =
        resolve_path_cached(string_t_bytes(blob_data[row]), path_sv, parsed, f0_cache, active);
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

}  // namespace omnibuf_duckdb
