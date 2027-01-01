#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "duckdb_extension.h"
#include "omnibuf/opaque.hpp"
#include "omnibuf/utf8.hpp"
#include "omnibuf/varint.hpp"
#include "omnibuf_scalars.hpp"

namespace omnibuf_duckdb {

inline bool validate_splice_field_num(int64_t fnum_in, uint32_t& out) noexcept {
  if (fnum_in <= 0 || fnum_in > static_cast<int64_t>(omnibuf::MAX_FIELD_NUMBER)) {
    return false;
  }
  out = static_cast<uint32_t>(fnum_in);
  return true;
}

template <typename AppendFn>
inline omnibuf::Result<void> splice_single_field(std::vector<uint8_t>& dst,
                                                 std::span<const uint8_t> raw,
                                                 uint32_t target_fnum,
                                                 AppendFn&& append_fn) {
  static constexpr std::array<uint64_t, 1> kDirty{uint64_t{1}};
  return omnibuf::detail::splice_fields_ordinal_into_impl<true>(
      dst, raw, std::span<const uint64_t>(kDirty), 1u,
      [target_fnum](uint32_t fnum) noexcept -> int64_t {
        return fnum == target_fnum ? int64_t{0} : int64_t{-1};
      },
      [&](std::vector<uint8_t>& out, size_t /*ord*/) -> const char* {
        return append_fn(out);
      });
}

// ---------------------------------------------------------------------------
// omnibuf_splice_int(BLOB, BIGINT, BIGINT) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_splice_int(duckdb_function_info info,
                                  duckdb_data_chunk input,
                                  duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector fnum_vec = duckdb_data_chunk_get_vector(input, 1);
  duckdb_vector val_vec = duckdb_data_chunk_get_vector(input, 2);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* fnum_data = static_cast<const int64_t*>(duckdb_vector_get_data(fnum_vec));
  const auto* val_data = static_cast<const int64_t*>(duckdb_vector_get_data(val_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* fnum_val = duckdb_vector_get_validity(fnum_vec);
  const uint64_t* val_val = duckdb_vector_get_validity(val_vec);
  uint64_t* out_val = nullptr;
  std::vector<uint8_t> scratch;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(fnum_val, row) ||
        !row_is_valid(val_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    uint32_t fnum = 0;
    if (!validate_splice_field_num(fnum_data[row], fnum)) {
      duckdb_scalar_function_set_error(
          info, "omnibuf_splice_int: field number must be between 1 and 536870911");
      return;
    }
    const int64_t v = val_data[row];
    scratch.clear();
    auto r = splice_single_field(scratch, string_t_bytes(blob_data[row]), fnum,
                                 [fnum, v](std::vector<uint8_t>& out) -> const char* {
                                   omnibuf::append_tag(out, fnum, omnibuf::WireSint);
                                   omnibuf::append_varint(out, omnibuf::encode_zigzag(v));
                                   return nullptr;
                                 });
    if (!r) {
      duckdb_scalar_function_set_error(info, r.error().c_str());
      return;
    }
    assign_vector_bytes(output, row, scratch.data(), scratch.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_splice_uint(BLOB, BIGINT, UBIGINT) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_splice_uint(duckdb_function_info info,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector fnum_vec = duckdb_data_chunk_get_vector(input, 1);
  duckdb_vector val_vec = duckdb_data_chunk_get_vector(input, 2);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* fnum_data = static_cast<const int64_t*>(duckdb_vector_get_data(fnum_vec));
  const auto* val_data = static_cast<const uint64_t*>(duckdb_vector_get_data(val_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* fnum_val = duckdb_vector_get_validity(fnum_vec);
  const uint64_t* val_val = duckdb_vector_get_validity(val_vec);
  uint64_t* out_val = nullptr;
  std::vector<uint8_t> scratch;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(fnum_val, row) ||
        !row_is_valid(val_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    uint32_t fnum = 0;
    if (!validate_splice_field_num(fnum_data[row], fnum)) {
      duckdb_scalar_function_set_error(
          info, "omnibuf_splice_uint: field number must be between 1 and 536870911");
      return;
    }
    const uint64_t v = val_data[row];
    scratch.clear();
    auto r = splice_single_field(scratch, string_t_bytes(blob_data[row]), fnum,
                                 [fnum, v](std::vector<uint8_t>& out) -> const char* {
                                   omnibuf::append_tag(out, fnum, omnibuf::WireUint);
                                   omnibuf::append_varint(out, v);
                                   return nullptr;
                                 });
    if (!r) {
      duckdb_scalar_function_set_error(info, r.error().c_str());
      return;
    }
    assign_vector_bytes(output, row, scratch.data(), scratch.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_splice_text(BLOB, BIGINT, VARCHAR) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_splice_text(duckdb_function_info info,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector fnum_vec = duckdb_data_chunk_get_vector(input, 1);
  duckdb_vector val_vec = duckdb_data_chunk_get_vector(input, 2);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* fnum_data = static_cast<const int64_t*>(duckdb_vector_get_data(fnum_vec));
  const auto* val_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(val_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* fnum_val = duckdb_vector_get_validity(fnum_vec);
  const uint64_t* val_val = duckdb_vector_get_validity(val_vec);
  uint64_t* out_val = nullptr;
  std::vector<uint8_t> scratch;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(fnum_val, row) ||
        !row_is_valid(val_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    uint32_t fnum = 0;
    if (!validate_splice_field_num(fnum_data[row], fnum)) {
      duckdb_scalar_function_set_error(
          info, "omnibuf_splice_text: field number must be between 1 and 536870911");
      return;
    }
    const auto sv = string_t_view(val_data[row]);
    if (!omnibuf::is_valid_utf8(sv)) {
      duckdb_scalar_function_set_error(info, "omnibuf_splice_text: invalid UTF-8 string");
      return;
    }
    scratch.clear();
    auto r = splice_single_field(scratch, string_t_bytes(blob_data[row]), fnum,
                                 [fnum, sv](std::vector<uint8_t>& out) -> const char* {
                                   omnibuf::append_tag(out, fnum, omnibuf::WireString);
                                   omnibuf::append_varint(out, sv.size());
                                   out.insert(out.end(), sv.begin(), sv.end());
                                   return nullptr;
                                 });
    if (!r) {
      duckdb_scalar_function_set_error(info, r.error().c_str());
      return;
    }
    assign_vector_bytes(output, row, scratch.data(), scratch.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_splice_bool(BLOB, BIGINT, BOOLEAN) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_splice_bool(duckdb_function_info info,
                                   duckdb_data_chunk input,
                                   duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector fnum_vec = duckdb_data_chunk_get_vector(input, 1);
  duckdb_vector val_vec = duckdb_data_chunk_get_vector(input, 2);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* fnum_data = static_cast<const int64_t*>(duckdb_vector_get_data(fnum_vec));
  const auto* val_data = static_cast<const bool*>(duckdb_vector_get_data(val_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* fnum_val = duckdb_vector_get_validity(fnum_vec);
  const uint64_t* val_val = duckdb_vector_get_validity(val_vec);
  uint64_t* out_val = nullptr;
  std::vector<uint8_t> scratch;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(fnum_val, row) ||
        !row_is_valid(val_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    uint32_t fnum = 0;
    if (!validate_splice_field_num(fnum_data[row], fnum)) {
      duckdb_scalar_function_set_error(
          info, "omnibuf_splice_bool: field number must be between 1 and 536870911");
      return;
    }
    const bool v = val_data[row];
    scratch.clear();
    auto r = splice_single_field(
        scratch, string_t_bytes(blob_data[row]), fnum,
        [fnum, v](std::vector<uint8_t>& out) -> const char* {
          omnibuf::append_tag(out, fnum, v ? omnibuf::WireBoolTrue : omnibuf::WireBoolFalse);
          return nullptr;
        });
    if (!r) {
      duckdb_scalar_function_set_error(info, r.error().c_str());
      return;
    }
    assign_vector_bytes(output, row, scratch.data(), scratch.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_splice_float(BLOB, BIGINT, DOUBLE) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_splice_float(duckdb_function_info info,
                                    duckdb_data_chunk input,
                                    duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector fnum_vec = duckdb_data_chunk_get_vector(input, 1);
  duckdb_vector val_vec = duckdb_data_chunk_get_vector(input, 2);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* fnum_data = static_cast<const int64_t*>(duckdb_vector_get_data(fnum_vec));
  const auto* val_data = static_cast<const double*>(duckdb_vector_get_data(val_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* fnum_val = duckdb_vector_get_validity(fnum_vec);
  const uint64_t* val_val = duckdb_vector_get_validity(val_vec);
  uint64_t* out_val = nullptr;
  std::vector<uint8_t> scratch;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(fnum_val, row) ||
        !row_is_valid(val_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    uint32_t fnum = 0;
    if (!validate_splice_field_num(fnum_data[row], fnum)) {
      duckdb_scalar_function_set_error(
          info, "omnibuf_splice_float: field number must be between 1 and 536870911");
      return;
    }
    const double v = val_data[row];
    scratch.clear();
    auto r = splice_single_field(scratch, string_t_bytes(blob_data[row]), fnum,
                                 [fnum, v](std::vector<uint8_t>& out) -> const char* {
                                   omnibuf::append_tag(out, fnum, omnibuf::WireFloat64);
                                   omnibuf::append_u64_le(out, omnibuf::float64_to_bits(v));
                                   return nullptr;
                                 });
    if (!r) {
      duckdb_scalar_function_set_error(info, r.error().c_str());
      return;
    }
    assign_vector_bytes(output, row, scratch.data(), scratch.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_splice_clear(BLOB, BIGINT) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_splice_clear(duckdb_function_info info,
                                    duckdb_data_chunk input,
                                    duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector fnum_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* fnum_data = static_cast<const int64_t*>(duckdb_vector_get_data(fnum_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* fnum_val = duckdb_vector_get_validity(fnum_vec);
  uint64_t* out_val = nullptr;
  std::vector<uint8_t> scratch;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(fnum_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    uint32_t fnum = 0;
    if (!validate_splice_field_num(fnum_data[row], fnum)) {
      duckdb_scalar_function_set_error(
          info, "omnibuf_splice_clear: field number must be between 1 and 536870911");
      return;
    }
    scratch.clear();
    auto r = splice_single_field(scratch, string_t_bytes(blob_data[row]), fnum,
                                 [](std::vector<uint8_t>& /*out*/) -> const char* {
                                   return nullptr;
                                 });
    if (!r) {
      duckdb_scalar_function_set_error(info, r.error().c_str());
      return;
    }
    assign_vector_bytes(output, row, scratch.data(), scratch.size());
  }
}

}  // namespace omnibuf_duckdb
