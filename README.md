# omnibuf-duckdb

DuckDB loadable extension for [OmniBuf v1](https://omnibuf.com/spec/v1) binary payloads and `.obuf` files. Built in C++20 over DuckDB's stable C Extension API (`C_STRUCT`, v1.2.0) and the header-only [`omnibuf-cpp`](https://github.com/omnibuf/omnibuf-cpp) codec.

All scalar functions operate vectorized across DuckDB `DataChunk` batches. Numeric path lookups walk Prefix-Varint field headers in place with zero per-row heap allocation.

## Quick Start

```sql
LOAD '/absolute/path/to/omnibuf.duckdb_extension';

-- Inspect .obuf files directly via table function
SELECT
    filename,
    omnibuf_valid(payload) AS valid,
    omnibuf_get_uint(payload, '1') AS asn,
    omnibuf_get_text(payload, '9.3') AS city,
    omnibuf_get_text(payload, 'location.city') AS city_named,
    omnibuf_get_array_text(payload, '7') AS tags,
    omnibuf_get_array_int(payload, '8') AS prefixes
FROM read_omnibuf('testdata/peer_update.*.obuf')
ORDER BY filename;
```

Start DuckDB with `-unsigned` for locally compiled binaries:

```bash
duckdb -unsigned -c "LOAD '$(pwd)/build/omnibuf.duckdb_extension'; SELECT omnibuf_valid(''::BLOB);"
```

On macOS, DuckDB's hardened runtime requires an absolute path in `LOAD`.

## SQL Function Reference

### Validation, JSON Codec & Schema Inspection

| Function | Return Type | Behavior |
| --- | --- | --- |
| `omnibuf_valid(payload)` | `BOOLEAN` | Full v1 structural, UTF-8, depth (`<= 32`), and Field #0 validation. Returns `false` on corrupt bytes and `NULL` on `NULL` input. |
| `omnibuf_to_json(payload)` | `VARCHAR` | Schema-less blind decode. Uses Field #0 names where present, falling back to `field_<N>`. |
| `omnibuf_from_json(json[, self_describing])` | `BLOB` | Encodes a JSON object into OmniBuf v1 wire bytes. Prepends Field #0 metadata by default (`self_describing = true`). |
| `omnibuf_schema(payload)` | `VARCHAR` | Returns Field #0 `SchemaMeta` (`type_name`, `fields`, `children`) as JSON, or `NULL` if absent. |

### Zero-Decode Field & List Extraction

Paths accept dot-separated numeric field numbers (`'9.3'`) and Field #0 names (`'location.city'`), as well as mixed paths (`'location.3'`, `'9.city'`). Pure numeric paths skip Field #0 parsing completely.

| Function | Return Type | Supported Wire Types |
| --- | --- | --- |
| `omnibuf_get_uint(payload, path)` | `UBIGINT` | `WireUint`, `WireFixed32`, `WireFixed64` |
| `omnibuf_get_int(payload, path)` | `BIGINT` | `WireSint`, `WireSfixed32`, `WireSfixed64` |
| `omnibuf_get_float(payload, path)` | `DOUBLE` | `WireFloat32`, `WireFloat64` |
| `omnibuf_get_text(payload, path)` | `VARCHAR` | `WireString` (UTF-8 validated) |
| `omnibuf_get_bytes(payload, path)` | `BLOB` | `WireBytes` |
| `omnibuf_get_bool(payload, path)` | `BOOLEAN` | `WireBoolFalse`, `WireBoolTrue` |
| `omnibuf_get_submsg(payload, path)` | `BLOB` | `WireSubMsg` (concatenates repeated segments) |
| `omnibuf_wire_type(payload, path)` | `VARCHAR` | `uint`, `sint`, `bool`, `fixed32`, `fixed64`, `sfixed32`, `sfixed64`, `float32`, `float64`, `string`, `bytes`, `submsg`, `array`, `map`, `ext` |
| `omnibuf_get_array_int(payload, path)` | `BIGINT[]` | `WireArray` of `sint`, `sfixed32`, `sfixed64`, `uint`, `fixed32`, `fixed64` |
| `omnibuf_get_array_text(payload, path)` | `VARCHAR[]` | `WireArray` of `WireString` (UTF-8 validated) |

### In-Place Wire Splicing

All splicing functions update top-level field numbers (`1..536870911`), preserve untouched fields and Field #0 metadata verbatim, and deduplicate repeated tags.

| Function | Return Type | Behavior |
| --- | --- | --- |
| `omnibuf_splice_int(payload, field_num, val)` | `BLOB` | Replaces or appends `WireSint` |
| `omnibuf_splice_uint(payload, field_num, val)` | `BLOB` | Replaces or appends `WireUint` |
| `omnibuf_splice_text(payload, field_num, val)` | `BLOB` | Replaces or appends UTF-8 `WireString` |
| `omnibuf_splice_bool(payload, field_num, val)` | `BLOB` | Replaces or appends `WireBoolTrue` / `WireBoolFalse` |
| `omnibuf_splice_float(payload, field_num, val)` | `BLOB` | Replaces or appends `WireFloat64` |
| `omnibuf_splice_clear(payload, field_num)` | `BLOB` | Removes all occurrences of `field_num` |

### Table Functions

- `read_omnibuf(path_or_glob [, framed := false])`
- `read_omnibuf_framed(path_or_glob)`

Both emit `(filename VARCHAR, row_num BIGINT, payload BLOB, json VARCHAR)` and support projection pushdown so `json` is only decoded when projected. Set `framed := true` (or call `read_omnibuf_framed`) to stream 4-byte little-endian length-delimited `.obuf` records from each matched file.

```sql
-- Raw single-record files matching a glob
SELECT filename, omnibuf_get_text(payload, '9.3') AS city
FROM read_omnibuf('testdata/*.obuf');

-- Length-delimited stream files
SELECT row_num, omnibuf_get_uint(payload, '1') AS asn
FROM read_omnibuf('logs/peers-*.obuf', framed := true);
```

## Benchmarks (1,000,000 Rows)

Measured on `darwin_arm64` with DuckDB `v2.0.1` over 1,000,000 distinct `PeerUpdate` rows (8 cities, unique per-row sequence numbers, median of 5 runs after warmup). Full machine-readable results live in [`testdata/benchmarks.json`](testdata/benchmarks.json).

### Query Latency (Extracting Nested `location.city`)

| Query | Format & Path | Median Latency | Throughput | vs JSON |
| --- | --- | ---: | ---: | ---: |
| `GROUP BY city` | OmniBuf shared (`'9.3'`) | **60.0 ms** | 16.7M rows/s | **4.10x faster** |
| `GROUP BY city` | OmniBuf Field #0 (`'9.3'`) | **119.0 ms** | 8.4M rows/s | **2.07x faster** |
| `GROUP BY city` | DuckDB `json_extract_string` | 246.0 ms | 4.1M rows/s | 1.00x |
| `GROUP BY city` | OmniBuf Field #0 (`'location.city'`) | 443.0 ms | 2.3M rows/s | 0.56x |
| `WHERE city = 'Frankfurt'` | OmniBuf shared (`'9.3'`) | **68.0 ms** | 14.7M rows/s | **2.84x faster** |
| `WHERE city = 'Frankfurt'` | OmniBuf Field #0 (`'9.3'`) | **118.0 ms** | 8.5M rows/s | **1.64x faster** |
| `WHERE city = 'Frankfurt'` | DuckDB `json_extract_string` | 193.0 ms | 5.2M rows/s | 1.00x |
| `WHERE city = 'Frankfurt'` | OmniBuf Field #0 (`'location.city'`) | 465.0 ms | 2.2M rows/s | 0.42x |

### Storage Footprint (1,000,000 Unique Rows)

| Representation | Uncompressed Payload | Avg Row Size | DuckDB `.db` File |
| --- | ---: | ---: | ---: |
| OmniBuf (shared schema) | **372.4 MB** (-53.5%) | 372.4 B | **120.3 MB** (-46.9%) |
| OmniBuf (with Field #0) | 636.4 MB (-20.6%) | 636.4 B | 268.4 MB |
| Compact JSON | 801.4 MB | 801.4 B | 226.5 MB |

## Building & Testing

Toolchain versions are pinned in `mise.toml`:

```bash
mise install
just build   # Builds build/omnibuf.duckdb_extension
just test    # Runs test/sql/omnibuf.sql + negative checks against DuckDB CLI
just bench   # Runs 1M-row benchmark and updates testdata/benchmarks.json
```

`CMakeLists.txt` automatically picks up a sibling `../omnibuf-cpp/include` checkout when present and falls back to CMake `FetchContent` (`v0.1.12`) for standalone builds.

## License

Apache License 2.0. See [LICENSE](LICENSE). Vendored DuckDB C Extension API headers under `third_party/duckdb/` and `scripts/append_extension_metadata.py` are MIT-licensed by DuckDB Labs.
