#pragma once

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "duckdb_extension.h"
#include "omnibuf/blind.hpp"
#include "omnibuf/varint.hpp"
#include "omnibuf_scalars.hpp"

namespace omnibuf_duckdb {

inline constexpr uint32_t kMaxFrameBytes = 64u * 1024u * 1024u;

inline bool has_glob_chars(std::string_view p) noexcept {
  return p.find_first_of("*?[") != std::string_view::npos;
}

// Matches a single path component against a glob pattern supporting *, ?, and [abc]/[a-z].
inline bool match_glob_segment(std::string_view pat, std::string_view text) noexcept {
  size_t pi = 0;
  size_t ti = 0;
  size_t star_pi = std::string_view::npos;
  size_t star_ti = 0;

  while (ti < text.size()) {
    if (pi < pat.size() && pat[pi] == '?') {
      ++pi;
      ++ti;
    } else if (pi < pat.size() && pat[pi] == '*') {
      star_pi = pi++;
      star_ti = ti;
    } else if (pi < pat.size() && pat[pi] == '[') {
      size_t close = pat.find(']', pi + 1);
      if (close == std::string_view::npos) {
        if (pat[pi] != text[ti]) {
          if (star_pi == std::string_view::npos) return false;
          pi = star_pi + 1;
          ti = ++star_ti;
          continue;
        }
        ++pi;
        ++ti;
      } else {
        bool negate = false;
        size_t idx = pi + 1;
        if (idx < close && (pat[idx] == '!' || pat[idx] == '^')) {
          negate = true;
          ++idx;
        }
        bool matched = false;
        const unsigned char tc = static_cast<unsigned char>(text[ti]);
        while (idx < close) {
          if (idx + 2 < close && pat[idx + 1] == '-') {
            const unsigned char lo = static_cast<unsigned char>(pat[idx]);
            const unsigned char hi = static_cast<unsigned char>(pat[idx + 2]);
            if (tc >= lo && tc <= hi) matched = true;
            idx += 3;
          } else {
            if (tc == static_cast<unsigned char>(pat[idx])) matched = true;
            ++idx;
          }
        }
        if (negate) matched = !matched;
        if (matched) {
          pi = close + 1;
          ++ti;
        } else if (star_pi != std::string_view::npos) {
          pi = star_pi + 1;
          ti = ++star_ti;
        } else {
          return false;
        }
      }
    } else if (pi < pat.size() && pat[pi] == text[ti]) {
      ++pi;
      ++ti;
    } else if (star_pi != std::string_view::npos) {
      pi = star_pi + 1;
      ti = ++star_ti;
    } else {
      return false;
    }
  }
  while (pi < pat.size() && pat[pi] == '*') ++pi;
  return pi == pat.size();
}

inline void expand_glob_segments(const std::filesystem::path& base_dir,
                                 const std::vector<std::string>& segs,
                                 size_t idx,
                                 std::vector<std::string>& out) {
  namespace fs = std::filesystem;
  if (idx == segs.size()) {
    std::error_code ec;
    if (fs::is_regular_file(base_dir, ec)) {
      out.push_back(base_dir.generic_string());
    }
    return;
  }

  const std::string& seg = segs[idx];
  if (seg == "**") {
    // Match zero directory levels
    expand_glob_segments(base_dir, segs, idx + 1, out);
    // Match one or more directory levels
    std::error_code ec;
    const fs::path dir = base_dir.empty() ? fs::path(".") : base_dir;
    if (!fs::is_directory(dir, ec)) return;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
      if (ec) break;
      if (entry.is_directory(ec)) {
        const fs::path next = base_dir.empty() ? entry.path().filename()
                                               : (base_dir / entry.path().filename());
        expand_glob_segments(next, segs, idx, out);
      }
    }
    return;
  }

  if (!has_glob_chars(seg)) {
    const fs::path next = base_dir.empty() ? fs::path(seg) : (base_dir / seg);
    std::error_code ec;
    if (fs::exists(next, ec)) {
      expand_glob_segments(next, segs, idx + 1, out);
    }
    return;
  }

  std::error_code ec;
  const fs::path dir = base_dir.empty() ? fs::path(".") : base_dir;
  if (!fs::is_directory(dir, ec)) return;
  for (const auto& entry : fs::directory_iterator(dir, ec)) {
    if (ec) break;
    const std::string name = entry.path().filename().string();
    if (match_glob_segment(seg, name)) {
      const fs::path next = base_dir.empty() ? fs::path(name) : (base_dir / name);
      expand_glob_segments(next, segs, idx + 1, out);
    }
  }
}

inline std::vector<std::string> expand_path_pattern(const std::string& pattern) {
  namespace fs = std::filesystem;
  if (!has_glob_chars(pattern)) {
    std::error_code ec;
    if (fs::is_regular_file(pattern, ec)) {
      return {pattern};
    }
    return {};
  }

  fs::path p(pattern);
  fs::path root;
  std::vector<std::string> segs;
  for (const auto& part : p) {
    const std::string s = part.string();
    if (segs.empty() && root.empty() && (part == p.root_name() || part == p.root_directory())) {
      root /= part;
    } else if (segs.empty() && !root.empty() && part == p.root_directory()) {
      root /= part;
    } else if (!s.empty() && s != ".") {
      segs.push_back(s);
    }
  }

  std::vector<std::string> matches;
  expand_glob_segments(root, segs, 0, matches);
  std::sort(matches.begin(), matches.end());
  matches.erase(std::unique(matches.begin(), matches.end()), matches.end());
  return matches;
}

struct ReadOmnibufBindData {
  std::vector<std::string> files;
  bool framed = false;
};

struct ReadOmnibufInitData {
  size_t file_idx = 0;
  int64_t row_in_file = 0;
  std::ifstream stream;
  bool stream_open = false;
  std::vector<idx_t> column_ids;
  bool need_json = true;
};

inline void destroy_bind_data(void* ptr) { delete static_cast<ReadOmnibufBindData*>(ptr); }
inline void destroy_init_data(void* ptr) { delete static_cast<ReadOmnibufInitData*>(ptr); }

inline void read_omnibuf_bind_impl(duckdb_bind_info info, bool default_framed) {
  duckdb_value path_val = duckdb_bind_get_parameter(info, 0);
  if (!path_val || duckdb_is_null_value(path_val)) {
    if (path_val) duckdb_destroy_value(&path_val);
    duckdb_bind_set_error(info, "read_omnibuf: file path parameter cannot be NULL");
    return;
  }
  char* raw_path = duckdb_get_varchar(path_val);
  std::string pattern = raw_path ? std::string(raw_path) : std::string{};
  if (raw_path) duckdb_free(raw_path);
  duckdb_destroy_value(&path_val);

  bool framed = default_framed;
  if (!default_framed) {
    duckdb_value framed_val = duckdb_bind_get_named_parameter(info, "framed");
    if (framed_val) {
      if (!duckdb_is_null_value(framed_val)) {
        framed = duckdb_get_bool(framed_val);
      }
      duckdb_destroy_value(&framed_val);
    }
  }

  std::vector<std::string> files = expand_path_pattern(pattern);
  if (files.empty() && !has_glob_chars(pattern)) {
    std::string msg = "read_omnibuf: file not found: " + pattern;
    duckdb_bind_set_error(info, msg.c_str());
    return;
  }

  auto* bind = new ReadOmnibufBindData{std::move(files), framed};
  duckdb_bind_set_bind_data(info, bind, destroy_bind_data);
  if (!framed) {
    duckdb_bind_set_cardinality(info, static_cast<idx_t>(bind->files.size()), true);
  }

  duckdb_logical_type varchar_t = duckdb_create_logical_type(DUCKDB_TYPE_VARCHAR);
  duckdb_logical_type bigint_t = duckdb_create_logical_type(DUCKDB_TYPE_BIGINT);
  duckdb_logical_type blob_t = duckdb_create_logical_type(DUCKDB_TYPE_BLOB);

  duckdb_bind_add_result_column(info, "filename", varchar_t);
  duckdb_bind_add_result_column(info, "row_num", bigint_t);
  duckdb_bind_add_result_column(info, "payload", blob_t);
  duckdb_bind_add_result_column(info, "json", varchar_t);

  duckdb_destroy_logical_type(&varchar_t);
  duckdb_destroy_logical_type(&bigint_t);
  duckdb_destroy_logical_type(&blob_t);
}

inline void read_omnibuf_bind(duckdb_bind_info info) { read_omnibuf_bind_impl(info, false); }
inline void read_omnibuf_framed_bind(duckdb_bind_info info) { read_omnibuf_bind_impl(info, true); }

inline void read_omnibuf_init(duckdb_init_info info) {
  auto* state = new ReadOmnibufInitData{};
  const idx_t col_count = duckdb_init_get_column_count(info);
  state->column_ids.reserve(static_cast<size_t>(col_count));
  state->need_json = false;
  for (idx_t i = 0; i < col_count; ++i) {
    const idx_t cid = duckdb_init_get_column_index(info, i);
    state->column_ids.push_back(cid);
    if (cid == 3u) state->need_json = true;
  }
  duckdb_init_set_max_threads(info, 1);
  duckdb_init_set_init_data(info, state, destroy_init_data);
}

inline void emit_table_row(duckdb_data_chunk output,
                           const ReadOmnibufInitData& state,
                           idx_t out_row,
                           const std::string& filename,
                           int64_t row_num,
                           std::span<const uint8_t> payload,
                           std::vector<uint64_t*>& out_validities) {
  std::string decoded_json;
  bool json_ok = false;
  if (state.need_json) {
    auto res = omnibuf::decode_blind_json(payload);
    if (res) {
      decoded_json = std::move(res.value());
      json_ok = true;
    }
  }

  for (size_t out_col = 0; out_col < state.column_ids.size(); ++out_col) {
    const idx_t cid = state.column_ids[out_col];
    if (cid > 3u) continue;
    duckdb_vector vec = duckdb_data_chunk_get_vector(output, static_cast<idx_t>(out_col));
    switch (cid) {
      case 0:
        assign_vector_bytes(vec, out_row, filename.data(), filename.size());
        break;
      case 1:
        static_cast<int64_t*>(duckdb_vector_get_data(vec))[out_row] = row_num;
        break;
      case 2:
        assign_vector_bytes(vec, out_row, payload.data(), payload.size());
        break;
      case 3:
        if (json_ok) {
          assign_vector_bytes(vec, out_row, decoded_json.data(), decoded_json.size());
        } else {
          set_row_null(vec, out_validities[out_col], out_row);
        }
        break;
      default:
        break;
    }
  }
}

inline void read_omnibuf_scan(duckdb_function_info info, duckdb_data_chunk output) {
  const auto* bind = static_cast<const ReadOmnibufBindData*>(duckdb_function_get_bind_data(info));
  auto* state = static_cast<ReadOmnibufInitData*>(duckdb_function_get_init_data(info));
  const idx_t max_rows = duckdb_vector_size();
  idx_t emitted = 0;
  std::vector<uint8_t> buf;
  std::vector<uint64_t*> out_validities(state->column_ids.size(), nullptr);

  while (emitted < max_rows && state->file_idx < bind->files.size()) {
    const std::string& filename = bind->files[state->file_idx];
    if (!bind->framed) {
      std::ifstream in(filename, std::ios::binary | std::ios::ate);
      if (!in) {
        std::string msg = "read_omnibuf: failed to open file: " + filename;
        duckdb_function_set_error(info, msg.c_str());
        return;
      }
      const std::streamsize sz = in.tellg();
      if (sz < 0 || static_cast<uint64_t>(sz) > static_cast<uint64_t>(kMaxFrameBytes)) {
        std::string msg = "read_omnibuf: file size out of range: " + filename;
        duckdb_function_set_error(info, msg.c_str());
        return;
      }
      buf.resize(static_cast<size_t>(sz));
      in.seekg(0, std::ios::beg);
      if (sz > 0 && !in.read(reinterpret_cast<char*>(buf.data()), sz)) {
        std::string msg = "read_omnibuf: failed to read file: " + filename;
        duckdb_function_set_error(info, msg.c_str());
        return;
      }
      emit_table_row(output, *state, emitted, filename, 0, buf, out_validities);
      ++emitted;
      ++state->file_idx;
      continue;
    }

    // Framed mode: 4-byte little-endian uint32 length-prefixed .obuf records
    if (!state->stream_open) {
      state->stream.open(filename, std::ios::binary);
      if (!state->stream) {
        std::string msg = "read_omnibuf: failed to open framed file: " + filename;
        duckdb_function_set_error(info, msg.c_str());
        return;
      }
      state->stream_open = true;
      state->row_in_file = 0;
    }

    uint8_t hdr[4] = {};
    state->stream.read(reinterpret_cast<char*>(hdr), 4);
    const std::streamsize got = state->stream.gcount();
    if (got == 0) {
      state->stream.close();
      state->stream_open = false;
      ++state->file_idx;
      continue;
    }
    if (got != 4) {
      state->stream.close();
      state->stream_open = false;
      std::string msg = "read_omnibuf: truncated 4-byte frame length header in " + filename;
      duckdb_function_set_error(info, msg.c_str());
      return;
    }

    const uint32_t frame_len = omnibuf::read_u32_le(hdr);
    if (frame_len > kMaxFrameBytes) {
      state->stream.close();
      state->stream_open = false;
      std::string msg = "read_omnibuf: frame length exceeds 64 MiB limit in " + filename;
      duckdb_function_set_error(info, msg.c_str());
      return;
    }
    buf.resize(frame_len);
    if (frame_len > 0) {
      state->stream.read(reinterpret_cast<char*>(buf.data()),
                         static_cast<std::streamsize>(frame_len));
      if (state->stream.gcount() != static_cast<std::streamsize>(frame_len)) {
        state->stream.close();
        state->stream_open = false;
        std::string msg = "read_omnibuf: truncated frame payload in " + filename;
        duckdb_function_set_error(info, msg.c_str());
        return;
      }
    }

    emit_table_row(output, *state, emitted, filename, state->row_in_file, buf, out_validities);
    ++state->row_in_file;
    ++emitted;
  }

  duckdb_data_chunk_set_size(output, emitted);
}

inline bool register_table_functions(duckdb_connection con) {
  duckdb_logical_type varchar_t = duckdb_create_logical_type(DUCKDB_TYPE_VARCHAR);
  duckdb_logical_type bool_t = duckdb_create_logical_type(DUCKDB_TYPE_BOOLEAN);

  // read_omnibuf(VARCHAR [, framed := BOOLEAN])
  duckdb_table_function tf = duckdb_create_table_function();
  duckdb_table_function_set_name(tf, "read_omnibuf");
  duckdb_table_function_add_parameter(tf, varchar_t);
  duckdb_table_function_add_named_parameter(tf, "framed", bool_t);
  duckdb_table_function_set_bind(tf, read_omnibuf_bind);
  duckdb_table_function_set_init(tf, read_omnibuf_init);
  duckdb_table_function_set_function(tf, read_omnibuf_scan);
  duckdb_table_function_supports_projection_pushdown(tf, true);
  const bool ok1 = (duckdb_register_table_function(con, tf) == DuckDBSuccess);
  duckdb_destroy_table_function(&tf);

  // read_omnibuf_framed(VARCHAR)
  duckdb_table_function tff = duckdb_create_table_function();
  duckdb_table_function_set_name(tff, "read_omnibuf_framed");
  duckdb_table_function_add_parameter(tff, varchar_t);
  duckdb_table_function_set_bind(tff, read_omnibuf_framed_bind);
  duckdb_table_function_set_init(tff, read_omnibuf_init);
  duckdb_table_function_set_function(tff, read_omnibuf_scan);
  duckdb_table_function_supports_projection_pushdown(tff, true);
  const bool ok2 = (duckdb_register_table_function(con, tff) == DuckDBSuccess);
  duckdb_destroy_table_function(&tff);

  duckdb_destroy_logical_type(&varchar_t);
  duckdb_destroy_logical_type(&bool_t);
  return ok1 && ok2;
}

}  // namespace omnibuf_duckdb
