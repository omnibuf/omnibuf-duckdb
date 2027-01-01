#define DUCKDB_EXTENSION_NAME omnibuf

#include "duckdb_extension.h"

DUCKDB_EXTENSION_EXTERN

#include <initializer_list>

#include "omnibuf_scalars.hpp"
#include "omnibuf_splice.hpp"
#include "omnibuf_table.hpp"

namespace {

bool register_scalar(duckdb_connection con,
                     const char* name,
                     std::initializer_list<duckdb_type> params,
                     duckdb_logical_type ret_type,
                     duckdb_scalar_function_t fn) {
  duckdb_scalar_function sf = duckdb_create_scalar_function();
  duckdb_scalar_function_set_name(sf, name);
  for (duckdb_type pt : params) {
    duckdb_logical_type lt = duckdb_create_logical_type(pt);
    duckdb_scalar_function_add_parameter(sf, lt);
    duckdb_destroy_logical_type(&lt);
  }
  duckdb_scalar_function_set_return_type(sf, ret_type);
  duckdb_scalar_function_set_function(sf, fn);
  const bool ok = (duckdb_register_scalar_function(con, sf) == DuckDBSuccess);
  duckdb_destroy_scalar_function(&sf);
  return ok;
}

bool register_scalar_primitive(duckdb_connection con,
                               const char* name,
                               std::initializer_list<duckdb_type> params,
                               duckdb_type ret_type,
                               duckdb_scalar_function_t fn) {
  duckdb_logical_type rt = duckdb_create_logical_type(ret_type);
  const bool ok = register_scalar(con, name, params, rt, fn);
  duckdb_destroy_logical_type(&rt);
  return ok;
}

bool register_from_json_set(duckdb_connection con) {
  duckdb_scalar_function_set set = duckdb_create_scalar_function_set("omnibuf_from_json");
  duckdb_logical_type varchar_t = duckdb_create_logical_type(DUCKDB_TYPE_VARCHAR);
  duckdb_logical_type bool_t = duckdb_create_logical_type(DUCKDB_TYPE_BOOLEAN);
  duckdb_logical_type blob_t = duckdb_create_logical_type(DUCKDB_TYPE_BLOB);

  // Overload 1: omnibuf_from_json(VARCHAR) -> BLOB (self_describing = true)
  duckdb_scalar_function f1 = duckdb_create_scalar_function();
  duckdb_scalar_function_set_name(f1, "omnibuf_from_json");
  duckdb_scalar_function_add_parameter(f1, varchar_t);
  duckdb_scalar_function_set_return_type(f1, blob_t);
  duckdb_scalar_function_set_function(f1, omnibuf_duckdb::fn_omnibuf_from_json_1);
  bool ok = (duckdb_add_scalar_function_to_set(set, f1) == DuckDBSuccess);
  duckdb_destroy_scalar_function(&f1);

  // Overload 2: omnibuf_from_json(VARCHAR, BOOLEAN) -> BLOB
  duckdb_scalar_function f2 = duckdb_create_scalar_function();
  duckdb_scalar_function_set_name(f2, "omnibuf_from_json");
  duckdb_scalar_function_add_parameter(f2, varchar_t);
  duckdb_scalar_function_add_parameter(f2, bool_t);
  duckdb_scalar_function_set_return_type(f2, blob_t);
  duckdb_scalar_function_set_function(f2, omnibuf_duckdb::fn_omnibuf_from_json_2);
  ok = ok && (duckdb_add_scalar_function_to_set(set, f2) == DuckDBSuccess);
  duckdb_destroy_scalar_function(&f2);

  ok = ok && (duckdb_register_scalar_function_set(con, set) == DuckDBSuccess);

  duckdb_destroy_scalar_function_set(&set);
  duckdb_destroy_logical_type(&varchar_t);
  duckdb_destroy_logical_type(&bool_t);
  duckdb_destroy_logical_type(&blob_t);
  return ok;
}

}  // namespace

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-field-initializers"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif

DUCKDB_EXTENSION_ENTRYPOINT(duckdb_connection connection,
                            duckdb_extension_info info,
                            struct duckdb_extension_access* access) {
  bool ok = true;

  // Core validation, JSON codec, and schema inspection
  ok = ok && register_scalar_primitive(connection, "omnibuf_valid", {DUCKDB_TYPE_BLOB},
                                       DUCKDB_TYPE_BOOLEAN, omnibuf_duckdb::fn_omnibuf_valid);
  ok = ok && register_scalar_primitive(connection, "omnibuf_to_json", {DUCKDB_TYPE_BLOB},
                                       DUCKDB_TYPE_VARCHAR, omnibuf_duckdb::fn_omnibuf_to_json);
  ok = ok && register_from_json_set(connection);
  ok = ok && register_scalar_primitive(connection, "omnibuf_schema", {DUCKDB_TYPE_BLOB},
                                       DUCKDB_TYPE_VARCHAR, omnibuf_duckdb::fn_omnibuf_schema);

  // Zero-decode path getters
  ok = ok && register_scalar_primitive(connection, "omnibuf_get_uint",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_UBIGINT, omnibuf_duckdb::fn_omnibuf_get_uint);
  ok = ok && register_scalar_primitive(connection, "omnibuf_get_int",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_BIGINT, omnibuf_duckdb::fn_omnibuf_get_int);
  ok = ok && register_scalar_primitive(connection, "omnibuf_get_float",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_DOUBLE, omnibuf_duckdb::fn_omnibuf_get_float);
  ok = ok && register_scalar_primitive(connection, "omnibuf_get_text",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_VARCHAR, omnibuf_duckdb::fn_omnibuf_get_text);
  ok = ok && register_scalar_primitive(connection, "omnibuf_get_bytes",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_BLOB, omnibuf_duckdb::fn_omnibuf_get_bytes);
  ok = ok && register_scalar_primitive(connection, "omnibuf_get_bool",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_BOOLEAN, omnibuf_duckdb::fn_omnibuf_get_bool);
  ok = ok && register_scalar_primitive(connection, "omnibuf_get_submsg",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_BLOB, omnibuf_duckdb::fn_omnibuf_get_submsg);
  ok = ok && register_scalar_primitive(connection, "omnibuf_wire_type",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR},
                                       DUCKDB_TYPE_VARCHAR, omnibuf_duckdb::fn_omnibuf_wire_type);

  // DuckDB native LIST extraction
  {
    duckdb_logical_type bigint_t = duckdb_create_logical_type(DUCKDB_TYPE_BIGINT);
    duckdb_logical_type list_bigint_t = duckdb_create_list_type(bigint_t);
    ok = ok && register_scalar(connection, "omnibuf_get_array_int",
                               {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR}, list_bigint_t,
                               omnibuf_duckdb::fn_omnibuf_get_array_int);
    duckdb_destroy_logical_type(&list_bigint_t);
    duckdb_destroy_logical_type(&bigint_t);

    duckdb_logical_type varchar_t = duckdb_create_logical_type(DUCKDB_TYPE_VARCHAR);
    duckdb_logical_type list_varchar_t = duckdb_create_list_type(varchar_t);
    ok = ok && register_scalar(connection, "omnibuf_get_array_text",
                               {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_VARCHAR}, list_varchar_t,
                               omnibuf_duckdb::fn_omnibuf_get_array_text);
    duckdb_destroy_logical_type(&list_varchar_t);
    duckdb_destroy_logical_type(&varchar_t);
  }

  // In-place wire splicing
  ok = ok && register_scalar_primitive(
                 connection, "omnibuf_splice_int",
                 {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_BIGINT, DUCKDB_TYPE_BIGINT}, DUCKDB_TYPE_BLOB,
                 omnibuf_duckdb::fn_omnibuf_splice_int);
  ok = ok && register_scalar_primitive(
                 connection, "omnibuf_splice_uint",
                 {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_BIGINT, DUCKDB_TYPE_UBIGINT}, DUCKDB_TYPE_BLOB,
                 omnibuf_duckdb::fn_omnibuf_splice_uint);
  ok = ok && register_scalar_primitive(
                 connection, "omnibuf_splice_text",
                 {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_BIGINT, DUCKDB_TYPE_VARCHAR}, DUCKDB_TYPE_BLOB,
                 omnibuf_duckdb::fn_omnibuf_splice_text);
  ok = ok && register_scalar_primitive(
                 connection, "omnibuf_splice_bool",
                 {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_BIGINT, DUCKDB_TYPE_BOOLEAN}, DUCKDB_TYPE_BLOB,
                 omnibuf_duckdb::fn_omnibuf_splice_bool);
  ok = ok && register_scalar_primitive(
                 connection, "omnibuf_splice_float",
                 {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_BIGINT, DUCKDB_TYPE_DOUBLE}, DUCKDB_TYPE_BLOB,
                 omnibuf_duckdb::fn_omnibuf_splice_float);
  ok = ok && register_scalar_primitive(connection, "omnibuf_splice_clear",
                                       {DUCKDB_TYPE_BLOB, DUCKDB_TYPE_BIGINT}, DUCKDB_TYPE_BLOB,
                                       omnibuf_duckdb::fn_omnibuf_splice_clear);

  // Table functions: read_omnibuf / read_omnibuf_framed
  ok = ok && omnibuf_duckdb::register_table_functions(connection);

  if (!ok) {
    access->set_error(info, "omnibuf: failed to register extension functions");
    return false;
  }
  return true;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
