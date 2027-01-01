#pragma once

#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

#include "omnibuf/blind.hpp"
#include "omnibuf/decoder.hpp"
#include "omnibuf/encoder.hpp"
#include "omnibuf/field0.hpp"
#include "omnibuf/utf8.hpp"
#include "omnibuf/varint.hpp"

namespace omnibuf_duckdb {

// Serializes Field #0 SchemaMeta to canonical JSON matching:
// {"type_name":"...","fields":{"1":"name",...},"children":{"9":{...}}}
inline void append_schema_meta_json(std::string& out, const omnibuf::SchemaMeta& meta) {
  out.push_back('{');
  out += "\"type_name\":";
  omnibuf::detail::append_json_escaped_string(out, meta.type_name);
  out += ",\"fields\":{";
  bool first_f = true;
  for (const auto& [fnum, fname] : meta.fields) {
    if (!first_f) out.push_back(',');
    first_f = false;
    out.push_back('"');
    out += omnibuf::detail::int_to_dec(fnum);
    out += "\":";
    omnibuf::detail::append_json_escaped_string(out, fname);
  }
  out += "},\"children\":{";
  bool first_c = true;
  for (const auto& [fnum, child] : meta.children) {
    if (!child) continue;
    if (!first_c) out.push_back(',');
    first_c = false;
    out.push_back('"');
    out += omnibuf::detail::int_to_dec(fnum);
    out += "\":";
    append_schema_meta_json(out, *child);
  }
  out += "}}";
}

[[nodiscard]] inline std::string schema_meta_to_json(const omnibuf::SchemaMeta& meta) {
  std::string out;
  out.reserve(256);
  append_schema_meta_json(out, meta);
  return out;
}

// Strict RFC 8259 JSON parser preserving object key order and raw number lexemes
// for exact OmniBuf wire-type classification (matching omnibuf-cli).
namespace json_codec {

struct JsonValue;
struct JsonObject {
  std::vector<std::pair<std::string, JsonValue>> fields;
};
struct JsonArray {
  std::vector<JsonValue> elems;
};
struct JsonNumber {
  std::string raw;
};

struct JsonValue {
  using Storage = std::variant<std::monostate,
                               bool,
                               JsonNumber,
                               std::string,
                               std::unique_ptr<JsonArray>,
                               std::unique_ptr<JsonObject>>;
  Storage v;
};

class Parser {
 public:
  explicit Parser(std::string_view input) : s_(input) {}

  [[nodiscard]] omnibuf::Result<JsonValue> parse() {
    skip_ws();
    auto val = parse_value(0);
    if (!val) return omnibuf::Error{val.error()};
    skip_ws();
    if (pos_ != s_.size()) {
      return omnibuf::Error{"omnibuf_from_json: unexpected trailing characters after JSON value"};
    }
    return val;
  }

 private:
  void skip_ws() noexcept {
    while (pos_ < s_.size()) {
      const char c = s_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static void append_utf8_codepoint(std::string& dst, uint32_t cp) {
    if (cp <= 0x7Fu) {
      dst.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      dst.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      dst.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      dst.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      dst.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  [[nodiscard]] bool parse_hex4(uint32_t& out) noexcept {
    if (pos_ + 4 > s_.size()) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = s_[pos_ + static_cast<size_t>(i)];
      uint32_t d = 0;
      if (c >= '0' && c <= '9') {
        d = static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        d = static_cast<uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        d = static_cast<uint32_t>(c - 'A' + 10);
      } else {
        return false;
      }
      v = (v << 4) | d;
    }
    pos_ += 4;
    out = v;
    return true;
  }

  [[nodiscard]] omnibuf::Result<std::string> parse_string() {
    if (pos_ >= s_.size() || s_[pos_] != '"') {
      return omnibuf::Error{"omnibuf_from_json: expected '\"'"};
    }
    ++pos_;
    std::string out;
    while (pos_ < s_.size()) {
      const unsigned char c = static_cast<unsigned char>(s_[pos_++]);
      if (c == '"') {
        if (!omnibuf::is_valid_utf8(out)) {
          return omnibuf::Error{"omnibuf_from_json: invalid UTF-8 in JSON string"};
        }
        return out;
      }
      if (c < 0x20u) {
        return omnibuf::Error{"omnibuf_from_json: unescaped control character in JSON string"};
      }
      if (c != '\\') {
        out.push_back(static_cast<char>(c));
        continue;
      }
      if (pos_ >= s_.size()) {
        return omnibuf::Error{"omnibuf_from_json: truncated escape sequence"};
      }
      const char esc = s_[pos_++];
      switch (esc) {
        case '"':
        case '\\':
        case '/':
          out.push_back(esc);
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'u': {
          uint32_t cp = 0;
          if (!parse_hex4(cp)) {
            return omnibuf::Error{"omnibuf_from_json: invalid \\uXXXX escape"};
          }
          if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
              return omnibuf::Error{"omnibuf_from_json: unpaired high surrogate"};
            }
            pos_ += 2;
            uint32_t low = 0;
            if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) {
              return omnibuf::Error{"omnibuf_from_json: invalid low surrogate"};
            }
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
          } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return omnibuf::Error{"omnibuf_from_json: unexpected low surrogate"};
          }
          append_utf8_codepoint(out, cp);
          break;
        }
        default:
          return omnibuf::Error{"omnibuf_from_json: invalid JSON escape character"};
      }
    }
    return omnibuf::Error{"omnibuf_from_json: unterminated JSON string"};
  }

  [[nodiscard]] omnibuf::Result<JsonNumber> parse_number() {
    const size_t start = pos_;
    if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
    if (pos_ >= s_.size()) {
      return omnibuf::Error{"omnibuf_from_json: invalid JSON number"};
    }
    if (s_[pos_] == '0') {
      ++pos_;
    } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    } else {
      return omnibuf::Error{"omnibuf_from_json: invalid JSON number"};
    }
    if (pos_ < s_.size() && s_[pos_] == '.') {
      ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        return omnibuf::Error{"omnibuf_from_json: invalid fractional JSON number"};
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        return omnibuf::Error{"omnibuf_from_json: invalid exponent in JSON number"};
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    return JsonNumber{std::string(s_.substr(start, pos_ - start))};
  }

  [[nodiscard]] omnibuf::Result<JsonValue> parse_value(int depth) {
    if (depth > omnibuf::MAX_CONTAINER_DEPTH + 2) {
      return omnibuf::Error{"omnibuf_from_json: JSON nesting depth exceeds MAX_CONTAINER_DEPTH"};
    }
    skip_ws();
    if (pos_ >= s_.size()) {
      return omnibuf::Error{"omnibuf_from_json: unexpected end of JSON input"};
    }
    const char c = s_[pos_];
    if (c == '{') {
      ++pos_;
      auto obj = std::make_unique<JsonObject>();
      std::unordered_map<std::string, size_t> seen;
      skip_ws();
      if (pos_ < s_.size() && s_[pos_] == '}') {
        ++pos_;
        return JsonValue{std::move(obj)};
      }
      while (true) {
        skip_ws();
        auto key = parse_string();
        if (!key) return omnibuf::Error{key.error()};
        skip_ws();
        if (pos_ >= s_.size() || s_[pos_] != ':') {
          return omnibuf::Error{"omnibuf_from_json: expected ':' after object key"};
        }
        ++pos_;
        auto val = parse_value(depth + 1);
        if (!val) return omnibuf::Error{val.error()};
        auto it = seen.find(key.value());
        if (it != seen.end()) {
          obj->fields[it->second].second = std::move(val.value());
        } else {
          seen.emplace(key.value(), obj->fields.size());
          obj->fields.emplace_back(std::move(key.value()), std::move(val.value()));
        }
        skip_ws();
        if (pos_ >= s_.size()) {
          return omnibuf::Error{"omnibuf_from_json: unterminated JSON object"};
        }
        if (s_[pos_] == '}') {
          ++pos_;
          break;
        }
        if (s_[pos_] != ',') {
          return omnibuf::Error{"omnibuf_from_json: expected ',' or '}' in JSON object"};
        }
        ++pos_;
      }
      return JsonValue{std::move(obj)};
    }
    if (c == '[') {
      ++pos_;
      auto arr = std::make_unique<JsonArray>();
      skip_ws();
      if (pos_ < s_.size() && s_[pos_] == ']') {
        ++pos_;
        return JsonValue{std::move(arr)};
      }
      while (true) {
        auto elem = parse_value(depth + 1);
        if (!elem) return omnibuf::Error{elem.error()};
        arr->elems.push_back(std::move(elem.value()));
        skip_ws();
        if (pos_ >= s_.size()) {
          return omnibuf::Error{"omnibuf_from_json: unterminated JSON array"};
        }
        if (s_[pos_] == ']') {
          ++pos_;
          break;
        }
        if (s_[pos_] != ',') {
          return omnibuf::Error{"omnibuf_from_json: expected ',' or ']' in JSON array"};
        }
        ++pos_;
      }
      return JsonValue{std::move(arr)};
    }
    if (c == '"') {
      auto str = parse_string();
      if (!str) return omnibuf::Error{str.error()};
      return JsonValue{std::move(str.value())};
    }
    if (c == 't') {
      if (s_.substr(pos_, 4) != "true") {
        return omnibuf::Error{"omnibuf_from_json: invalid JSON token"};
      }
      pos_ += 4;
      return JsonValue{true};
    }
    if (c == 'f') {
      if (s_.substr(pos_, 5) != "false") {
        return omnibuf::Error{"omnibuf_from_json: invalid JSON token"};
      }
      pos_ += 5;
      return JsonValue{false};
    }
    if (c == 'n') {
      if (s_.substr(pos_, 4) != "null") {
        return omnibuf::Error{"omnibuf_from_json: invalid JSON token"};
      }
      pos_ += 4;
      return JsonValue{std::monostate{}};
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      auto num = parse_number();
      if (!num) return omnibuf::Error{num.error()};
      return JsonValue{std::move(num.value())};
    }
    return omnibuf::Error{"omnibuf_from_json: unexpected character in JSON"};
  }

  std::string_view s_;
  size_t pos_ = 0;
};

struct NumberClass {
  uint8_t kind = omnibuf::WireFloat64;
  uint64_t u64 = 0;
  int64_t i64 = 0;
  double f64 = 0.0;
};

[[nodiscard]] inline omnibuf::Result<NumberClass> classify_number(const std::string& raw) {
  const bool has_float_char = (raw.find_first_of(".eE") != std::string::npos);
  if (!has_float_char) {
    if (!raw.empty() && raw[0] != '-') {
      uint64_t u = 0;
      auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), u);
      if (ec == std::errc{} && ptr == raw.data() + raw.size()) {
        return NumberClass{omnibuf::WireUint, u, 0, static_cast<double>(u)};
      }
    } else if (raw != "-0") {
      int64_t i = 0;
      auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), i);
      if (ec == std::errc{} && ptr == raw.data() + raw.size()) {
        return NumberClass{omnibuf::WireSint, 0, i, static_cast<double>(i)};
      }
    }
  }
  char* endptr = nullptr;
  const double d = std::strtod(raw.c_str(), &endptr);
  if (endptr != raw.c_str() + raw.size() || !std::isfinite(d)) {
    return omnibuf::Error{"omnibuf_from_json: numeric literal out of IEEE-754 range"};
  }
  return NumberClass{omnibuf::WireFloat64, 0, 0, d};
}

[[nodiscard]] inline bool parse_explicit_field_key(std::string_view key, uint32_t& out) noexcept {
  if (!key.starts_with("field_")) return false;
  const std::string_view tail = key.substr(6);
  if (tail.empty() || tail[0] < '1' || tail[0] > '9') return false;
  uint64_t val = 0;
  for (char c : tail) {
    if (c < '0' || c > '9') return false;
    val = val * 10u + static_cast<uint64_t>(c - '0');
    if (val > omnibuf::MAX_FIELD_NUMBER) return false;
  }
  if (val == 0 || (val >= 19000u && val <= 19999u)) return false;
  out = static_cast<uint32_t>(val);
  return true;
}

[[nodiscard]] inline uint32_t next_available_fnum(std::unordered_set<uint32_t>& used,
                                                  uint32_t start) {
  uint32_t n = (start == 0) ? 1u : start;
  while (true) {
    if (n >= 19000u && n <= 19999u) n = 20000u;
    if (used.insert(n).second) return n;
    ++n;
  }
}

[[nodiscard]] inline std::optional<std::vector<uint8_t>> decode_base64_literal(
    std::string_view s) {
  if (!s.starts_with("base64:")) return std::nullopt;
  auto res = omnibuf::base64_decode(s.substr(7));
  if (!res) return std::nullopt;
  return std::move(res.value());
}

struct FieldAssignment {
  std::unordered_map<std::string, uint32_t> key_to_num;
  std::map<uint32_t, std::shared_ptr<FieldAssignment>> children;
  std::shared_ptr<omnibuf::SchemaMeta> meta;
};

inline void collect_child_objects(const JsonValue& val, std::vector<const JsonObject*>& dst) {
  if (const auto* obj_p = std::get_if<std::unique_ptr<JsonObject>>(&val.v)) {
    if (*obj_p) dst.push_back(obj_p->get());
  } else if (const auto* arr_p = std::get_if<std::unique_ptr<JsonArray>>(&val.v)) {
    if (*arr_p) {
      for (const auto& elem : (*arr_p)->elems) {
        collect_child_objects(elem, dst);
      }
    }
  }
}

[[nodiscard]] inline std::shared_ptr<FieldAssignment> build_field_assignment(
    const std::vector<const JsonObject*>& objs,
    int schema_depth) {
  std::vector<std::string> keys;
  std::unordered_set<std::string> seen;
  for (const JsonObject* obj : objs) {
    if (!obj) continue;
    for (const auto& [k, _] : obj->fields) {
      if (seen.insert(k).second) {
        keys.push_back(k);
      }
    }
  }

  auto assign = std::make_shared<FieldAssignment>();
  assign->meta = std::make_shared<omnibuf::SchemaMeta>();
  std::unordered_set<uint32_t> used;

  // First pass: reserve explicit "field_<N>" keys.
  for (const auto& k : keys) {
    uint32_t explicit_num = 0;
    if (parse_explicit_field_key(k, explicit_num) && used.insert(explicit_num).second) {
      assign->key_to_num[k] = explicit_num;
    }
  }
  // Second pass: assign sequential numbers to named keys.
  uint32_t next_num = 1;
  for (const auto& k : keys) {
    if (assign->key_to_num.find(k) != assign->key_to_num.end()) continue;
    const uint32_t fnum = next_available_fnum(used, next_num);
    next_num = fnum + 1;
    assign->key_to_num[k] = fnum;
    assign->meta->fields[fnum] = k;
  }

  for (const auto& k : keys) {
    const uint32_t fnum = assign->key_to_num[k];
    std::vector<const JsonObject*> child_objs;
    for (const JsonObject* obj : objs) {
      if (!obj) continue;
      for (const auto& [fk, fv] : obj->fields) {
        if (fk == k) collect_child_objects(fv, child_objs);
      }
    }
    if (!child_objs.empty()) {
      auto child_assign = build_field_assignment(child_objs, schema_depth + 2);
      assign->children[fnum] = child_assign;
      if (schema_depth + 3 <= omnibuf::MAX_CONTAINER_DEPTH && child_assign->meta &&
          (!child_assign->meta->fields.empty() || !child_assign->meta->children.empty())) {
        assign->meta->children[fnum] = child_assign->meta;
      }
    }
  }

  return assign;
}

inline omnibuf::Result<void> encode_object_body(std::vector<uint8_t>& dst,
                                                const JsonObject& obj,
                                                const FieldAssignment& assign,
                                                int depth);

inline omnibuf::Result<void> encode_array_body(std::vector<uint8_t>& dst,
                                               const JsonArray& arr,
                                               const FieldAssignment* child_assign,
                                               int depth) {
  if (depth > omnibuf::MAX_CONTAINER_DEPTH) {
    return omnibuf::Error{"omnibuf_from_json: nesting depth exceeds MAX_CONTAINER_DEPTH"};
  }
  std::vector<const JsonValue*> elems;
  elems.reserve(arr.elems.size());
  for (const auto& e : arr.elems) {
    if (!std::holds_alternative<std::monostate>(e.v)) {
      elems.push_back(&e);
    }
  }
  if (elems.empty()) {
    dst.push_back(child_assign ? omnibuf::WireSubMsg : omnibuf::WireUint);
    omnibuf::append_varint(dst, 0);
    return omnibuf::Result<void>::success();
  }

  const JsonValue& first = *elems[0];
  if (std::holds_alternative<bool>(first.v)) {
    dst.push_back(omnibuf::WireBoolFalse);
    omnibuf::append_varint(dst, elems.size());
    for (const JsonValue* e : elems) {
      const auto* b = std::get_if<bool>(&e->v);
      if (!b) return omnibuf::Error{"omnibuf_from_json: mixed types in boolean array"};
      dst.push_back(*b ? uint8_t{1} : uint8_t{0});
    }
    return omnibuf::Result<void>::success();
  }

  if (std::holds_alternative<std::string>(first.v)) {
    bool all_b64 = true;
    std::vector<std::vector<uint8_t>> b64_vals;
    for (const JsonValue* e : elems) {
      const auto* s = std::get_if<std::string>(&e->v);
      if (!s) return omnibuf::Error{"omnibuf_from_json: mixed types in string array"};
      if (all_b64) {
        auto dec = decode_base64_literal(*s);
        if (dec) {
          b64_vals.push_back(std::move(*dec));
        } else {
          all_b64 = false;
        }
      }
    }
    if (all_b64) {
      dst.push_back(omnibuf::WireBytes);
      omnibuf::append_varint(dst, b64_vals.size());
      for (const auto& b : b64_vals) {
        omnibuf::append_varint(dst, b.size());
        dst.insert(dst.end(), b.begin(), b.end());
      }
    } else {
      dst.push_back(omnibuf::WireString);
      omnibuf::append_varint(dst, elems.size());
      for (const JsonValue* e : elems) {
        const auto& s = std::get<std::string>(e->v);
        omnibuf::append_varint(dst, s.size());
        dst.insert(dst.end(), s.begin(), s.end());
      }
    }
    return omnibuf::Result<void>::success();
  }

  if (std::holds_alternative<JsonNumber>(first.v)) {
    bool all_uint = true;
    bool all_int = true;
    std::vector<uint64_t> u_vals;
    std::vector<int64_t> i_vals;
    std::vector<double> f_vals;
    u_vals.reserve(elems.size());
    i_vals.reserve(elems.size());
    f_vals.reserve(elems.size());

    for (const JsonValue* e : elems) {
      const auto* num = std::get_if<JsonNumber>(&e->v);
      if (!num) return omnibuf::Error{"omnibuf_from_json: mixed types in numeric array"};
      auto nc = classify_number(num->raw);
      if (!nc) return omnibuf::Error{nc.error()};
      if (nc.value().kind == omnibuf::WireUint) {
        u_vals.push_back(nc.value().u64);
        if (nc.value().u64 <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
          i_vals.push_back(static_cast<int64_t>(nc.value().u64));
        } else {
          all_int = false;
        }
        f_vals.push_back(static_cast<double>(nc.value().u64));
      } else if (nc.value().kind == omnibuf::WireSint) {
        all_uint = false;
        i_vals.push_back(nc.value().i64);
        f_vals.push_back(static_cast<double>(nc.value().i64));
      } else {
        all_uint = false;
        all_int = false;
        f_vals.push_back(nc.value().f64);
      }
    }
    if (all_uint) {
      dst.push_back(omnibuf::WireUint);
      omnibuf::append_varint(dst, u_vals.size());
      for (uint64_t u : u_vals) omnibuf::append_varint(dst, u);
    } else if (all_int) {
      dst.push_back(omnibuf::WireSint);
      omnibuf::append_varint(dst, i_vals.size());
      for (int64_t iv : i_vals) omnibuf::append_varint(dst, omnibuf::encode_zigzag(iv));
    } else {
      dst.push_back(omnibuf::WireFloat64);
      omnibuf::append_varint(dst, f_vals.size());
      for (double fv : f_vals) omnibuf::append_u64_le(dst, omnibuf::float64_to_bits(fv));
    }
    return omnibuf::Result<void>::success();
  }

  if (std::holds_alternative<std::unique_ptr<JsonObject>>(first.v)) {
    std::vector<const JsonObject*> objs;
    objs.reserve(elems.size());
    for (const JsonValue* e : elems) {
      const auto* op = std::get_if<std::unique_ptr<JsonObject>>(&e->v);
      if (!op || !*op) return omnibuf::Error{"omnibuf_from_json: mixed types in object array"};
      objs.push_back(op->get());
    }
    std::shared_ptr<FieldAssignment> local_assign;
    const FieldAssignment* use_assign = child_assign;
    if (!use_assign) {
      local_assign = build_field_assignment(objs, 1);
      use_assign = local_assign.get();
    }
    dst.push_back(omnibuf::WireSubMsg);
    omnibuf::append_varint(dst, objs.size());
    for (const JsonObject* obj : objs) {
      const size_t len_pos = dst.size();
      dst.push_back(0);
      dst.push_back(0);
      auto r = encode_object_body(dst, *obj, *use_assign, depth + 1);
      if (!r) return r;
      omnibuf::backpatch_container_len(dst, len_pos);
    }
    return omnibuf::Result<void>::success();
  }

  if (std::holds_alternative<std::unique_ptr<JsonArray>>(first.v)) {
    dst.push_back(omnibuf::WireArray);
    omnibuf::append_varint(dst, elems.size());
    for (const JsonValue* e : elems) {
      const auto* ap = std::get_if<std::unique_ptr<JsonArray>>(&e->v);
      if (!ap || !*ap) return omnibuf::Error{"omnibuf_from_json: mixed types in nested array"};
      const size_t len_pos = dst.size();
      dst.push_back(0);
      dst.push_back(0);
      auto r = encode_array_body(dst, **ap, child_assign, depth + 1);
      if (!r) return r;
      omnibuf::backpatch_container_len(dst, len_pos);
    }
    return omnibuf::Result<void>::success();
  }

  return omnibuf::Error{"omnibuf_from_json: unsupported array element type"};
}

inline omnibuf::Result<void> encode_object_body(std::vector<uint8_t>& dst,
                                                const JsonObject& obj,
                                                const FieldAssignment& assign,
                                                int depth) {
  if (depth > omnibuf::MAX_CONTAINER_DEPTH) {
    return omnibuf::Error{"omnibuf_from_json: nesting depth exceeds MAX_CONTAINER_DEPTH"};
  }
  for (const auto& [k, val] : obj.fields) {
    if (std::holds_alternative<std::monostate>(val.v)) {
      continue;
    }
    const uint32_t fnum = assign.key_to_num.at(k);
    const FieldAssignment* child_assign = nullptr;
    auto cit = assign.children.find(fnum);
    if (cit != assign.children.end()) child_assign = cit->second.get();

    if (const auto* b = std::get_if<bool>(&val.v)) {
      omnibuf::append_tag(dst, fnum, *b ? omnibuf::WireBoolTrue : omnibuf::WireBoolFalse);
    } else if (const auto* num = std::get_if<JsonNumber>(&val.v)) {
      auto nc = classify_number(num->raw);
      if (!nc) return omnibuf::Error{nc.error()};
      if (nc.value().kind == omnibuf::WireUint) {
        omnibuf::append_tag(dst, fnum, omnibuf::WireUint);
        omnibuf::append_varint(dst, nc.value().u64);
      } else if (nc.value().kind == omnibuf::WireSint) {
        omnibuf::append_tag(dst, fnum, omnibuf::WireSint);
        omnibuf::append_varint(dst, omnibuf::encode_zigzag(nc.value().i64));
      } else {
        omnibuf::append_tag(dst, fnum, omnibuf::WireFloat64);
        omnibuf::append_u64_le(dst, omnibuf::float64_to_bits(nc.value().f64));
      }
    } else if (const auto* s = std::get_if<std::string>(&val.v)) {
      if (auto raw_bytes = decode_base64_literal(*s)) {
        omnibuf::append_tag(dst, fnum, omnibuf::WireBytes);
        omnibuf::append_varint(dst, raw_bytes->size());
        dst.insert(dst.end(), raw_bytes->begin(), raw_bytes->end());
      } else {
        omnibuf::append_tag(dst, fnum, omnibuf::WireString);
        omnibuf::append_varint(dst, s->size());
        dst.insert(dst.end(), s->begin(), s->end());
      }
    } else if (const auto* sub = std::get_if<std::unique_ptr<JsonObject>>(&val.v)) {
      omnibuf::append_tag(dst, fnum, omnibuf::WireSubMsg);
      const size_t len_pos = dst.size();
      dst.push_back(0);
      dst.push_back(0);
      if (*sub && child_assign) {
        auto r = encode_object_body(dst, **sub, *child_assign, depth + 1);
        if (!r) return r;
      }
      omnibuf::backpatch_container_len(dst, len_pos);
    } else if (const auto* arr = std::get_if<std::unique_ptr<JsonArray>>(&val.v)) {
      omnibuf::append_tag(dst, fnum, omnibuf::WireArray);
      const size_t len_pos = dst.size();
      dst.push_back(0);
      dst.push_back(0);
      if (*arr) {
        auto r = encode_array_body(dst, **arr, child_assign, depth + 1);
        if (!r) return r;
      }
      omnibuf::backpatch_container_len(dst, len_pos);
    }
  }
  return omnibuf::Result<void>::success();
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> encode_json_to_omnibuf(
    std::string_view json_str,
    bool include_field0) {
  Parser parser(json_str);
  auto parsed = parser.parse();
  if (!parsed) return omnibuf::Error{parsed.error()};

  const auto* root_ptr = std::get_if<std::unique_ptr<JsonObject>>(&parsed.value().v);
  if (!root_ptr || !*root_ptr) {
    return omnibuf::Error{"omnibuf_from_json: top-level JSON value must be an object"};
  }
  const JsonObject& root = **root_ptr;
  std::vector<const JsonObject*> roots{&root};
  auto assign = build_field_assignment(roots, 1);

  std::vector<uint8_t> out;
  out.reserve(json_str.size());
  if (include_field0 && assign->meta &&
      (!assign->meta->fields.empty() || !assign->meta->children.empty())) {
    auto f0 = omnibuf::try_append_field0_schema_meta(out, *assign->meta);
    if (!f0) return omnibuf::Error{f0.error()};
  }
  auto r = encode_object_body(out, root, *assign, 0);
  if (!r) return omnibuf::Error{r.error()};
  return out;
}

}  // namespace json_codec
}  // namespace omnibuf_duckdb
