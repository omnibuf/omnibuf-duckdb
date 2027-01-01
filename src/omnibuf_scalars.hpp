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

inline std::span<const uint8_t> string_t_bytes(const duckdb_string_t& s) noexcept {
  const uint32_t len = s.value.inlined.length;
  const char* ptr = (len <= 12u) ? s.value.inlined.inlined : s.value.pointer.ptr;
  return {reinterpret_cast<const uint8_t*>(ptr), static_cast<size_t>(len)};
}

inline std::string_view string_t_view(const duckdb_string_t& s) noexcept {
  const uint32_t len = s.value.inlined.length;
  const char* ptr = (len <= 12u) ? s.value.inlined.inlined : s.value.pointer.ptr;
  return {ptr, static_cast<size_t>(len)};
}

inline void assign_vector_bytes(duckdb_vector vec, idx_t row, const void* ptr, size_t len) {
  static constexpr char kEmpty[1] = {'\0'};
  duckdb_vector_assign_string_element_len(vec, row, len == 0 ? kEmpty : static_cast<const char*>(ptr),
                                          static_cast<idx_t>(len));
}

inline void set_row_null(duckdb_vector output, uint64_t*& out_validity, idx_t row) {
  if (!out_validity) {
    duckdb_vector_ensure_validity_writable(output);
    out_validity = duckdb_vector_get_validity(output);
  }
  duckdb_validity_set_row_invalid(out_validity, row);
}

inline bool row_is_valid(const uint64_t* validity, idx_t row) noexcept {
  return validity == nullptr || duckdb_validity_row_is_valid(const_cast<uint64_t*>(validity), row);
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
    assign_vector_bytes(output, row, res.value().data(), res.value().size());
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
    assign_vector_bytes(output, row, enc.value().data(), enc.value().size());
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
    assign_vector_bytes(output, row, enc.value().data(), enc.value().size());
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
    assign_vector_bytes(output, row, json.data(), json.size());
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_uint(BLOB, VARCHAR) -> UBIGINT
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_uint(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  auto* out_data = static_cast<uint64_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;
  PathCache path_cache{};

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found) {
      set_row_null(output, out_val, row);
      continue;
    }
    switch (rf.wire_type) {
      case omnibuf::WireUint: {
        const auto [v, n] = omnibuf::decode_varint(rf.val_slice);
        if (n == 0) {
          set_row_null(output, out_val, row);
        } else {
          out_data[row] = v;
        }
        break;
      }
      case omnibuf::WireFixed32: {
        if (rf.val_slice.size() < 4) {
          set_row_null(output, out_val, row);
        } else {
          out_data[row] = static_cast<uint64_t>(omnibuf::read_u32_le(rf.val_slice.data()));
        }
        break;
      }
      case omnibuf::WireFixed64: {
        if (rf.val_slice.size() < 8) {
          set_row_null(output, out_val, row);
        } else {
          out_data[row] = omnibuf::read_u64_le(rf.val_slice.data());
        }
        break;
      }
      default:
        set_row_null(output, out_val, row);
        break;
    }
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_int(BLOB, VARCHAR) -> BIGINT
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_int(duckdb_function_info /*info*/,
                               duckdb_data_chunk input,
                               duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  auto* out_data = static_cast<int64_t*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;
  PathCache path_cache{};

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found) {
      set_row_null(output, out_val, row);
      continue;
    }
    switch (rf.wire_type) {
      case omnibuf::WireSint: {
        const auto [v, n] = omnibuf::decode_varint(rf.val_slice);
        if (n == 0) {
          set_row_null(output, out_val, row);
        } else {
          out_data[row] = omnibuf::decode_zigzag(v);
        }
        break;
      }
      case omnibuf::WireSfixed32: {
        if (rf.val_slice.size() < 4) {
          set_row_null(output, out_val, row);
        } else {
          out_data[row] =
              static_cast<int64_t>(static_cast<int32_t>(omnibuf::read_u32_le(rf.val_slice.data())));
        }
        break;
      }
      case omnibuf::WireSfixed64: {
        if (rf.val_slice.size() < 8) {
          set_row_null(output, out_val, row);
        } else {
          out_data[row] = static_cast<int64_t>(omnibuf::read_u64_le(rf.val_slice.data()));
        }
        break;
      }
      default:
        set_row_null(output, out_val, row);
        break;
    }
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_float(BLOB, VARCHAR) -> DOUBLE
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_float(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  auto* out_data = static_cast<double*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;
  PathCache path_cache{};

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found) {
      set_row_null(output, out_val, row);
      continue;
    }
    if (rf.wire_type == omnibuf::WireFloat32 && rf.val_slice.size() >= 4) {
      out_data[row] =
          static_cast<double>(omnibuf::bits_to_float32(omnibuf::read_u32_le(rf.val_slice.data())));
    } else if (rf.wire_type == omnibuf::WireFloat64 && rf.val_slice.size() >= 8) {
      out_data[row] = omnibuf::bits_to_float64(omnibuf::read_u64_le(rf.val_slice.data()));
    } else {
      set_row_null(output, out_val, row);
    }
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_text(BLOB, VARCHAR) -> VARCHAR
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_text(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  uint64_t* out_val = nullptr;
  PathCache path_cache{};

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found || rf.wire_type != omnibuf::WireString) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto sr = omnibuf::read_str_slice_fast(rf.val_slice, 0);
    if (!sr) {
      set_row_null(output, out_val, row);
      continue;
    }
    assign_vector_bytes(output, row, sr.ptr, sr.len);
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_bytes(BLOB, VARCHAR) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_bytes(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  uint64_t* out_val = nullptr;
  PathCache path_cache{};

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found || rf.wire_type != omnibuf::WireBytes) {
      set_row_null(output, out_val, row);
      continue;
    }
    const auto br = omnibuf::read_len_slice_fast(rf.val_slice, 0, 0);
    if (!br) {
      set_row_null(output, out_val, row);
      continue;
    }
    assign_vector_bytes(output, row, br.ptr, br.len);
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_bool(BLOB, VARCHAR) -> BOOLEAN
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_bool(duckdb_function_info /*info*/,
                                duckdb_data_chunk input,
                                duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  auto* out_data = static_cast<bool*>(duckdb_vector_get_data(output));
  uint64_t* out_val = nullptr;
  PathCache path_cache{};

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found) {
      set_row_null(output, out_val, row);
      continue;
    }
    if (rf.wire_type == omnibuf::WireBoolTrue) {
      out_data[row] = true;
    } else if (rf.wire_type == omnibuf::WireBoolFalse) {
      out_data[row] = false;
    } else {
      set_row_null(output, out_val, row);
    }
  }
}

// ---------------------------------------------------------------------------
// omnibuf_get_submsg(BLOB, VARCHAR) -> BLOB
// ---------------------------------------------------------------------------
inline void fn_omnibuf_get_submsg(duckdb_function_info /*info*/,
                                  duckdb_data_chunk input,
                                  duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  uint64_t* out_val = nullptr;
  PathCache path_cache{};
  std::vector<uint8_t> merged;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found || rf.wire_type != omnibuf::WireSubMsg) {
      set_row_null(output, out_val, row);
      continue;
    }
    // Concatenate all WireSubMsg occurrences for final_field_num in parent_msg (zero-copy when 1).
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
      assign_vector_bytes(output, row, single.data(), single.size());
    } else {
      assign_vector_bytes(output, row, merged.data(), merged.size());
    }
  }
}

// ---------------------------------------------------------------------------
// omnibuf_wire_type(BLOB, VARCHAR) -> VARCHAR
// ---------------------------------------------------------------------------
inline void fn_omnibuf_wire_type(duckdb_function_info /*info*/,
                                 duckdb_data_chunk input,
                                 duckdb_vector output) {
  const idx_t count = duckdb_data_chunk_get_size(input);
  duckdb_vector blob_vec = duckdb_data_chunk_get_vector(input, 0);
  duckdb_vector path_vec = duckdb_data_chunk_get_vector(input, 1);
  const auto* blob_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(blob_vec));
  const auto* path_data = static_cast<const duckdb_string_t*>(duckdb_vector_get_data(path_vec));
  const uint64_t* blob_val = duckdb_vector_get_validity(blob_vec);
  const uint64_t* path_val = duckdb_vector_get_validity(path_vec);
  uint64_t* out_val = nullptr;
  PathCache path_cache{};

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
    if (!rf.found) {
      set_row_null(output, out_val, row);
      continue;
    }
    const char* name = wire_type_name(rf.wire_type);
    if (!name) {
      set_row_null(output, out_val, row);
      continue;
    }
    duckdb_vector_assign_string_element(output, row, name);
  }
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
  std::vector<int64_t> row_vals;
  idx_t total_children = 0;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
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
  std::vector<std::string_view> row_strs;
  idx_t total_children = 0;

  for (idx_t row = 0; row < count; ++row) {
    if (!row_is_valid(blob_val, row) || !row_is_valid(path_val, row)) {
      entries[row] = {0, 0};
      set_row_null(output, out_val, row);
      continue;
    }
    const ParsedPath parsed = path_cache.resolve(string_t_view(path_data[row]));
    const ResolvedField rf = resolve_path(string_t_bytes(blob_data[row]), parsed);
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
    for (idx_t k = 0; k < elem_count; ++k) {
      const auto sv = row_strs[static_cast<size_t>(k)];
      assign_vector_bytes(child_vec, total_children + k, sv.data(), sv.size());
    }
    entries[row] = {total_children, elem_count};
    total_children += elem_count;
  }
  duckdb_list_vector_set_size(output, total_children);
}

}  // namespace omnibuf_duckdb
