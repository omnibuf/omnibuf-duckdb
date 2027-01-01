-- Comprehensive SQL integration test suite for omnibuf-duckdb.
-- Executed via test/run_tests.py with __EXT_PATH__ and __TMP_DIR__ substituted.

LOAD '__EXT_PATH__';

-- Helper macro for concise assertions: raises an error if cond is not true.
CREATE OR REPLACE MACRO assert_true(cond, msg) AS (
    CASE WHEN cond IS TRUE THEN 'ok' ELSE error('ASSERTION FAILED: ' || msg) END
);

-- =========================================================================
-- 1. omnibuf_valid: valid golden files, empty message, NULL, hostile bytes
-- =========================================================================
SELECT assert_true(
    (SELECT bool_and(omnibuf_valid(payload)) FROM read_omnibuf('testdata/*.obuf')),
    'all 4 golden testdata/*.obuf files must validate'
);

SELECT assert_true(omnibuf_valid(''::BLOB) = true, 'empty blob is valid empty OmniBuf message');
SELECT assert_true(omnibuf_valid(NULL::BLOB) IS NULL, 'omnibuf_valid(NULL) returns NULL');

-- Corrupt / hostile wire vectors: must return false and never throw
SELECT assert_true(omnibuf_valid('\x02'::BLOB) = false, 'truncated 2-byte varint tag');
SELECT assert_true(omnibuf_valid('\x08'::BLOB) = false, 'reserved prefix-varint byte 0x08');
SELECT assert_true(omnibuf_valid('\x35\x21abc'::BLOB) = false, 'truncated WireString payload');
SELECT assert_true(omnibuf_valid('\x35\x05\xFF\xFE'::BLOB) = false, 'invalid UTF-8 in WireString');
SELECT assert_true(omnibuf_valid('\x01\x01'::BLOB) = false, 'Field #0 with WireUint instead of WireSubMsg');
SELECT assert_true(omnibuf_valid('\x19\x05\x35\x21'::BLOB) = false, 'corrupt inner Field #0 SchemaMeta');
SELECT assert_true(omnibuf_valid('\x29\x01\x02'::BLOB) = false, 'truncated WireFixed32');
SELECT assert_true(omnibuf_valid('\x2B\x01\x02\x03\x04'::BLOB) = false, 'truncated WireFixed64');
SELECT assert_true(omnibuf_valid('\x3F\x01'::BLOB) = false, 'WireExtended with zero ByteLen missing subtype ID');
SELECT assert_true(omnibuf_valid('\x3F\x03\x7F'::BLOB) = true, 'WireExtended with 1-byte subtype ID is structurally valid');

-- Nesting depth > 32 (34 nested WireSubMsg wrappers on field 1)
-- Tag for field 1 WireSubMsg = (1<<4)|12 = 28 -> varint 1-byte = (28<<1)|1 = 0x39
WITH RECURSIVE deep(lvl, blob_val) AS (
    SELECT 0, ''::BLOB
    UNION ALL
    SELECT lvl + 1,
           '\x39'::BLOB || unhex(lpad(to_hex(((octet_length(blob_val) << 1) | 1)::INTEGER), 2, '0')) || blob_val
    FROM deep
    WHERE lvl < 34
)
SELECT assert_true(
    (SELECT omnibuf_valid(blob_val) FROM deep WHERE lvl = 32) = true
    AND (SELECT omnibuf_valid(blob_val) FROM deep WHERE lvl = 34) = false,
    'depth 32 must validate and depth 34 must fail'
);

-- =========================================================================
-- 2. Scalar getters: numeric paths, Field #0 named paths, mixed paths
-- =========================================================================
CREATE TEMP TABLE golden AS
SELECT filename, payload FROM read_omnibuf('testdata/*.obuf');

-- peer_update.field0.obuf
WITH p AS (SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.field0.obuf')
SELECT
    assert_true(omnibuf_get_uint(b, '1') = 64512::UBIGINT, 'peer_update field 1 numeric'),
    assert_true(omnibuf_get_uint(b, 'asn') = 64512::UBIGINT, 'peer_update asn named'),
    assert_true(omnibuf_get_text(b, '2') = 'edge-rtr-fra01.core.backbone.net', 'peer_update field 2'),
    assert_true(omnibuf_get_text(b, 'router_id') = 'edge-rtr-fra01.core.backbone.net', 'peer_update router_id'),
    assert_true(omnibuf_get_bool(b, '3') = true, 'peer_update field 3 bool'),
    assert_true(omnibuf_get_bool(b, 'active') = true, 'peer_update active bool'),
    assert_true(omnibuf_get_uint(b, '4') = 1849203::UBIGINT, 'peer_update uptime_sec'),
    assert_true(omnibuf_get_int(b, '5') = -62, 'peer_update rssi_dbm numeric'),
    assert_true(omnibuf_get_int(b, 'rssi_dbm') = -62, 'peer_update rssi_dbm named'),
    assert_true(abs(omnibuf_get_float(b, '6') - 0.42875) < 1e-6, 'peer_update cpu_load numeric'),
    assert_true(abs(omnibuf_get_float(b, 'cpu_load') - 0.42875) < 1e-6, 'peer_update cpu_load named'),
    assert_true(omnibuf_get_text(b, '9.3') = 'Frankfurt', 'peer_update 9.3 numeric nested'),
    assert_true(omnibuf_get_text(b, 'location.city') = 'Frankfurt', 'peer_update location.city named nested'),
    assert_true(omnibuf_get_text(b, 'location.3') = 'Frankfurt', 'peer_update location.3 mixed nested'),
    assert_true(omnibuf_get_text(b, '9.city') = 'Frankfurt', 'peer_update 9.city mixed nested'),
    assert_true(omnibuf_get_uint(b, 'location.rack') = 42::UBIGINT, 'peer_update location.rack'),
    assert_true(abs(omnibuf_get_float(b, 'location.latitude') - 50.1109) < 1e-6, 'peer_update location.latitude'),
    assert_true(omnibuf_get_uint(b, 'sequence') = 9876543210::UBIGINT, 'peer_update sequence u64'),
    assert_true(omnibuf_valid(omnibuf_get_submsg(b, '9')) = true, 'peer_update get_submsg(9) valid'),
    assert_true(omnibuf_get_text(omnibuf_get_submsg(b, 'location'), '3') = 'Frankfurt', 'chained get_submsg -> get_text'),
    assert_true(omnibuf_get_array_text(b, '7') = ['tier1', 'ebgp', 'eu-central', 'ixp-de-cix'], 'peer_update tags array'),
    assert_true(omnibuf_get_array_text(b, 'tags') = ['tier1', 'ebgp', 'eu-central', 'ixp-de-cix'], 'peer_update tags named'),
    assert_true(omnibuf_get_array_int(b, '8') = [167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040], 'peer_update prefixes array'),
    assert_true(omnibuf_get_array_int(b, 'prefixes') = [167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040], 'peer_update prefixes named')
FROM p;

-- peer_update.shared.obuf (no Field #0)
WITH p AS (SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.shared.obuf')
SELECT
    assert_true(omnibuf_get_text(b, '9.3') = 'Frankfurt', 'shared numeric path works'),
    assert_true(omnibuf_get_text(b, 'location.city') IS NULL, 'shared named path returns NULL'),
    assert_true(omnibuf_schema(b) IS NULL, 'shared blob has NULL schema')
FROM p;

-- all_wire_types.field0.obuf
WITH a AS (SELECT payload AS b FROM golden WHERE filename = 'testdata/all_wire_types.field0.obuf')
SELECT
    assert_true(omnibuf_get_uint(b, 'u32') = 64512::UBIGINT, 'all_wire_types u32'),
    assert_true(omnibuf_get_int(b, 's64') = -123456789, 'all_wire_types s64'),
    assert_true(omnibuf_get_bool(b, 'flag_false') = false, 'all_wire_types flag_false'),
    assert_true(omnibuf_get_bool(b, 'flag_true') = true, 'all_wire_types flag_true'),
    assert_true(abs(omnibuf_get_float(b, 'f32') - 2.5) < 1e-6, 'all_wire_types f32'),
    assert_true(abs(omnibuf_get_float(b, 'f64') - 3.141592653589793) < 1e-12, 'all_wire_types f64'),
    assert_true(omnibuf_get_text(b, 'title') = 'omnibuf-golden-v2', 'all_wire_types title'),
    assert_true(omnibuf_get_bytes(b, 'raw_bytes') = '\xCA\xFE\xBA\xBE'::BLOB, 'all_wire_types raw_bytes'),
    assert_true(omnibuf_get_text(b, 'primary.label') = 'primary-sub', 'all_wire_types primary.label'),
    assert_true(omnibuf_get_array_int(b, 's64_arr') = [-8192, -1, 0, 1, 8192], 'all_wire_types s64_arr'),
    assert_true(omnibuf_get_array_int(b, 'u32_arr') = [0, 127, 128, 16384], 'all_wire_types u32_arr'),
    assert_true(omnibuf_get_array_text(b, 'tags') = ['alpha', 'beta', 'gamma'], 'all_wire_types tags'),
    assert_true(omnibuf_wire_type(b, 'u32') = 'uint', 'wire_type uint'),
    assert_true(omnibuf_wire_type(b, 's64') = 'sint', 'wire_type sint'),
    assert_true(omnibuf_wire_type(b, 'flag_false') = 'bool', 'wire_type bool false'),
    assert_true(omnibuf_wire_type(b, 'flag_true') = 'bool', 'wire_type bool true'),
    assert_true(omnibuf_wire_type(b, 'f32') = 'float32', 'wire_type float32'),
    assert_true(omnibuf_wire_type(b, 'f64') = 'float64', 'wire_type float64'),
    assert_true(omnibuf_wire_type(b, 'title') = 'string', 'wire_type string'),
    assert_true(omnibuf_wire_type(b, 'raw_bytes') = 'bytes', 'wire_type bytes'),
    assert_true(omnibuf_wire_type(b, 'primary') = 'submsg', 'wire_type submsg'),
    assert_true(omnibuf_wire_type(b, 'tags') = 'array', 'wire_type array'),
    assert_true(omnibuf_wire_type(b, 'metrics') = 'map', 'wire_type map'),
    assert_true(omnibuf_wire_type(b, 'does_not_exist') IS NULL, 'wire_type absent is NULL')
FROM a;

-- Fixed-width wire types (fixed32=4, fixed64=5, sfixed32=6, sfixed64=7) + ext=15
-- Field 1 fixed32: tag = (1<<4)|4 = 20 -> (20<<1)|1 = 0x29, val = 0x01020304 LE = 67305985
-- Field 2 fixed64: tag = (2<<4)|5 = 37 -> (37<<1)|1 = 0x4B, val = 0x0100000000000000 LE = 1
-- Field 3 sfixed32: tag = (3<<4)|6 = 54 -> (54<<1)|1 = 0x6D, val = -42 (0xFFFFFFD6 LE = D6 FF FF FF)
-- Field 4 sfixed64: tag = (4<<4)|7 = 71 -> (71<<1)|1 = 0x8F, val = -1000 (18 FC FF FF FF FF FF FF)
-- Field 5 ext: tag = (5<<4)|15 = 95 -> (95<<1)|1 = 0xBF, len = 1 (0x03), subtype = 0x01
WITH f AS (
    SELECT '\x29\x01\x02\x03\x04\x4B\x01\x00\x00\x00\x00\x00\x00\x00\x6D\xD6\xFF\xFF\xFF\x8F\x18\xFC\xFF\xFF\xFF\xFF\xFF\xFF\xBF\x03\x01'::BLOB AS b
)
SELECT
    assert_true(omnibuf_wire_type(b, '1') = 'fixed32', 'wire_type fixed32'),
    assert_true(omnibuf_wire_type(b, '2') = 'fixed64', 'wire_type fixed64'),
    assert_true(omnibuf_wire_type(b, '3') = 'sfixed32', 'wire_type sfixed32'),
    assert_true(omnibuf_wire_type(b, '4') = 'sfixed64', 'wire_type sfixed64'),
    assert_true(omnibuf_wire_type(b, '5') = 'ext', 'wire_type ext'),
    assert_true(omnibuf_get_uint(b, '1') = 67305985::UBIGINT, 'get_uint fixed32'),
    assert_true(omnibuf_get_uint(b, '2') = 1::UBIGINT, 'get_uint fixed64'),
    assert_true(omnibuf_get_int(b, '3') = -42, 'get_int sfixed32'),
    assert_true(omnibuf_get_int(b, '4') = -1000, 'get_int sfixed64')
FROM f;

-- Type mismatches, invalid paths, corrupt blobs, NULL propagation
WITH p AS (SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.field0.obuf')
SELECT
    assert_true(omnibuf_get_int(b, '2') IS NULL, 'get_int on string is NULL'),
    assert_true(omnibuf_get_text(b, '1') IS NULL, 'get_text on uint is NULL'),
    assert_true(omnibuf_get_bool(b, '1') IS NULL, 'get_bool on uint is NULL'),
    assert_true(omnibuf_get_float(b, '1') IS NULL, 'get_float on uint is NULL'),
    assert_true(omnibuf_get_bytes(b, '2') IS NULL, 'get_bytes on string is NULL'),
    assert_true(omnibuf_get_submsg(b, '2') IS NULL, 'get_submsg on string is NULL'),
    assert_true(omnibuf_get_array_int(b, '7') IS NULL, 'get_array_int on string array is NULL'),
    assert_true(omnibuf_get_array_text(b, '8') IS NULL, 'get_array_text on int array is NULL'),
    assert_true(omnibuf_get_text(b, '') IS NULL, 'empty path is NULL'),
    assert_true(omnibuf_get_text(b, '.1') IS NULL, 'leading dot path is NULL'),
    assert_true(omnibuf_get_text(b, '9.') IS NULL, 'trailing dot path is NULL'),
    assert_true(omnibuf_get_text(b, '0') IS NULL, 'field 0 path is NULL'),
    assert_true(omnibuf_get_text(NULL::BLOB, '9.3') IS NULL, 'NULL blob propagates NULL'),
    assert_true(omnibuf_get_text(b, NULL::VARCHAR) IS NULL, 'NULL path propagates NULL'),
    assert_true(omnibuf_get_text('\x08'::BLOB, '1') IS NULL, 'corrupt blob returns NULL'),
    assert_true(omnibuf_get_text('\x35\x05\xFF\xFE'::BLOB, '1') IS NULL, 'get_text rejects invalid UTF-8'),
    assert_true(omnibuf_to_json('\x3F\x03\x7F'::BLOB) IS NULL, 'to_json rejects unrecognized WireExtended'),
    assert_true(omnibuf_to_json('\x08'::BLOB) IS NULL, 'to_json corrupt blob returns NULL'),
    assert_true(omnibuf_to_json(NULL::BLOB) IS NULL, 'to_json NULL returns NULL')
FROM p;

-- WireArray fixed32/sfixed32/fixed64/sfixed64 + repeated segment concatenation + overflow guard
-- Field 1 WireArray: tag = (1<<4)|13 = 29 -> (29<<1)|1 = 0x3B
-- sfixed32 array [ -1, 2 ]: body = [0x06, 0x05, FF FF FF FF, 02 00 00 00] (10 bytes -> len varint 0x15)
-- fixed32 array [ 10, 20 ]: body = [0x04, 0x05, 0A 00 00 00, 14 00 00 00] (10 bytes -> len varint 0x15)
-- sfixed64 array [ -9 ]: body = [0x07, 0x03, F7 FF FF FF FF FF FF FF] (10 bytes -> len varint 0x15)
-- fixed64 array [ 100 ]: body = [0x05, 0x03, 64 00 00 00 00 00 00 00] (10 bytes -> len varint 0x15)
-- fixed64 overflow array [ UINT64_MAX ]: body = [0x05, 0x03, FF FF FF FF FF FF FF FF] (10 bytes -> len 0x15)
WITH arrs AS (
    SELECT
        '\x3B\x15\x06\x05\xFF\xFF\xFF\xFF\x02\x00\x00\x00'::BLOB AS sf32,
        '\x3B\x15\x04\x05\x0A\x00\x00\x00\x14\x00\x00\x00'::BLOB AS f32,
        '\x3B\x15\x07\x03\xF7\xFF\xFF\xFF\xFF\xFF\xFF\xFF'::BLOB AS sf64,
        '\x3B\x15\x05\x03\x64\x00\x00\x00\x00\x00\x00\x00'::BLOB AS f64,
        '\x3B\x15\x05\x03\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF'::BLOB AS f64_ovf,
        '\x3B\x0D\x0A\x03\x05\xFF\xFE'::BLOB AS bad_utf8_arr
)
SELECT
    assert_true(omnibuf_get_array_int(sf32, '1') = [-1, 2], 'get_array_int sfixed32'),
    assert_true(omnibuf_get_array_int(f32, '1') = [10, 20], 'get_array_int fixed32'),
    assert_true(omnibuf_get_array_int(sf64, '1') = [-9], 'get_array_int sfixed64'),
    assert_true(omnibuf_get_array_int(f64, '1') = [100], 'get_array_int fixed64'),
    assert_true(omnibuf_get_array_int(sf32 || sf32, '1') = [-1, 2, -1, 2], 'get_array_int concatenates repeated WireArray segments'),
    assert_true(omnibuf_get_array_int(f64_ovf, '1') IS NULL, 'get_array_int returns NULL on uint64 > INT64_MAX'),
    assert_true(omnibuf_get_array_text(bad_utf8_arr, '1') IS NULL, 'get_array_text rejects invalid UTF-8 element')
FROM arrs;

-- Repeated WireSubMsg segment concatenation via omnibuf_get_submsg & nested path
WITH sub_cat AS (
    SELECT omnibuf_from_json('{"field_9":{"field_1":"eu"}}', false) ||
           omnibuf_from_json('{"field_9":{"field_3":"Zurich"}}', false) AS b
)
SELECT
    assert_true(omnibuf_get_text(b, '9.1') = 'eu', 'merged nested submsg preserves first segment field'),
    assert_true(omnibuf_get_text(b, '9.3') = 'Zurich', 'merged nested submsg reads second segment field'),
    assert_true(omnibuf_get_text(omnibuf_get_submsg(b, '9'), '1') = 'eu'
                AND omnibuf_get_text(omnibuf_get_submsg(b, '9'), '3') = 'Zurich',
                'omnibuf_get_submsg concatenates repeated segments')
FROM sub_cat;

-- =========================================================================
-- 3. omnibuf_to_json, omnibuf_from_json, omnibuf_schema
-- =========================================================================
WITH p AS (SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.field0.obuf')
SELECT
    assert_true(json_extract_string(omnibuf_to_json(b), '$.location.city') = 'Frankfurt', 'to_json uses Field #0 names'),
    assert_true(json_extract_string(omnibuf_schema(b), '$.fields."1"') = 'asn', 'schema exposes field 1 name'),
    assert_true(json_extract_string(omnibuf_schema(b), '$.children."9".fields."3"') = 'city', 'schema exposes nested children')
FROM p;

WITH p AS (SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.shared.obuf')
SELECT
    assert_true(json_extract_string(omnibuf_to_json(b), '$.field_9.field_3') = 'Frankfurt', 'to_json falls back to field_<N>')
FROM p;

-- Round-trip omnibuf_from_json (default Field #0 on)
WITH j AS (
    SELECT omnibuf_from_json('{"asn":64512,"rssi":-55,"cpu":0.75,"ok":true,"tags":["a","b"],"nums":[-10,0,42],"raw":"base64:yv66vg==","loc":{"city":"Tokyo"},"empty_arr":[]}') AS b
)
SELECT
    assert_true(omnibuf_valid(b) = true, 'from_json produces valid OmniBuf'),
    assert_true(omnibuf_get_uint(b, 'asn') = 64512::UBIGINT, 'from_json uint'),
    assert_true(omnibuf_get_int(b, 'rssi') = -55, 'from_json sint'),
    assert_true(abs(omnibuf_get_float(b, 'cpu') - 0.75) < 1e-12, 'from_json float64'),
    assert_true(omnibuf_get_bool(b, 'ok') = true, 'from_json bool'),
    assert_true(omnibuf_get_array_text(b, 'tags') = ['a', 'b'], 'from_json array_text'),
    assert_true(omnibuf_get_array_int(b, 'nums') = [-10, 0, 42], 'from_json array_int'),
    assert_true(omnibuf_get_array_int(b, 'empty_arr') = [], 'from_json empty array'),
    assert_true(omnibuf_get_bytes(b, 'raw') = '\xCA\xFE\xBA\xBE'::BLOB, 'from_json base64 bytes'),
    assert_true(omnibuf_get_text(b, 'loc.city') = 'Tokyo', 'from_json nested path'),
    assert_true(omnibuf_schema(b) IS NOT NULL, 'from_json default includes Field #0'),
    assert_true(json_extract_string(omnibuf_to_json(b), '$.loc.city') = 'Tokyo', 'from_json -> to_json roundtrip')
FROM j;

-- omnibuf_from_json with self_describing = false and explicit field_<N> keys
WITH j AS (
    SELECT omnibuf_from_json('{"field_9":{"field_3":"Osaka"},"field_1":777}', false) AS b
)
SELECT
    assert_true(omnibuf_valid(b) = true, 'from_json(false) valid'),
    assert_true(omnibuf_schema(b) IS NULL, 'from_json(false) omits Field #0'),
    assert_true(omnibuf_get_text(b, '9.3') = 'Osaka', 'from_json explicit field_9.field_3'),
    assert_true(omnibuf_get_uint(b, '1') = 777::UBIGINT, 'from_json explicit field_1'),
    assert_true(omnibuf_from_json(NULL::VARCHAR) IS NULL, 'from_json(NULL) is NULL'),
    assert_true(omnibuf_from_json('{}', NULL::BOOLEAN) IS NULL, 'from_json(str, NULL) is NULL'),
    assert_true(octet_length(omnibuf_from_json('{}')) = 0, 'from_json empty object is 0 bytes')
FROM j;

-- =========================================================================
-- 4. Splicing functions (replace, append, clear, dedup, unknown preservation)
-- =========================================================================
WITH p AS (SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.field0.obuf'),
spliced AS (
    SELECT
        b AS orig,
        omnibuf_splice_int(
            omnibuf_splice_uint(
                omnibuf_splice_text(
                    omnibuf_splice_bool(
                        omnibuf_splice_float(
                            omnibuf_splice_clear(b, 4),
                            6, 0.99
                        ),
                        3, false
                    ),
                    2, 'edge-rtr-nyc01'
                ),
                1, 65001
            ),
            5, -48
        ) AS s
    FROM p
)
SELECT
    assert_true(omnibuf_valid(s) = true, 'spliced packet is valid'),
    assert_true(omnibuf_get_uint(s, 'asn') = 65001::UBIGINT, 'splice_uint updated asn'),
    assert_true(omnibuf_get_text(s, 'router_id') = 'edge-rtr-nyc01', 'splice_text updated router_id'),
    assert_true(omnibuf_get_bool(s, 'active') = false, 'splice_bool updated active'),
    assert_true(omnibuf_get_uint(s, 'uptime_sec') IS NULL, 'splice_clear removed uptime_sec'),
    assert_true(omnibuf_get_int(s, 'rssi_dbm') = -48, 'splice_int updated rssi_dbm'),
    assert_true(abs(omnibuf_get_float(s, 'cpu_load') - 0.99) < 1e-12, 'splice_float updated cpu_load'),
    assert_true(omnibuf_get_text(s, 'location.city') = 'Frankfurt', 'splice preserved untouched nested location'),
    assert_true(omnibuf_get_array_text(s, 'tags') = ['tier1', 'ebgp', 'eu-central', 'ixp-de-cix'], 'splice preserved untouched array'),
    assert_true(omnibuf_schema(s) = omnibuf_schema(orig), 'splice preserved Field #0 verbatim')
FROM spliced;

-- High field number append + repeated-tag deduplication
WITH dup AS (
    SELECT payload || payload AS doubled FROM golden WHERE filename = 'testdata/peer_update.shared.obuf'
),
res AS (
    SELECT
        omnibuf_splice_int(omnibuf_splice_uint(doubled, 1, 12345), 100000, -777) AS s1,
        omnibuf_splice_clear(doubled, 1) AS s2
    FROM dup
)
SELECT
    assert_true(omnibuf_valid(s1) = true, 'dedup splice valid'),
    assert_true(omnibuf_get_uint(s1, '1') = 12345::UBIGINT, 'dedup splice replaced repeated field 1'),
    assert_true(omnibuf_get_int(s1, '100000') = -777, 'splice appended large field 100000'),
    assert_true(omnibuf_get_uint(s2, '1') IS NULL, 'splice_clear stripped all duplicate occurrences of field 1'),
    assert_true(omnibuf_splice_int(NULL::BLOB, 1, 5) IS NULL, 'splice NULL blob -> NULL'),
    assert_true(omnibuf_splice_clear(NULL::BLOB, 1) IS NULL, 'splice_clear NULL -> NULL')
FROM res;

-- =========================================================================
-- 5. Vectorized multi-chunk execution (> 2,048 rows, mixed NULLs & corrupt)
-- =========================================================================
CREATE TEMP TABLE big_batch AS
WITH base AS (
    SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.field0.obuf'
)
SELECT
    i,
    CASE
        WHEN i % 100 = 0 THEN NULL::BLOB
        WHEN i % 100 = 1 THEN '\x08\xFF'::BLOB
        ELSE omnibuf_splice_uint(base.b, 1, (64500 + (i % 50))::UBIGINT)
    END AS payload
FROM range(10000) t(i), base;

SELECT assert_true(
    (SELECT count(*) FROM big_batch WHERE omnibuf_valid(payload) IS NULL) = 100
    AND (SELECT count(*) FROM big_batch WHERE omnibuf_valid(payload) = false) = 100
    AND (SELECT count(*) FROM big_batch WHERE omnibuf_valid(payload) = true) = 9800
    AND (SELECT count(*) FROM big_batch WHERE omnibuf_get_text(payload, '9.3') = 'Frankfurt') = 9800
    AND (SELECT count(*) FROM big_batch WHERE omnibuf_get_text(payload, 'location.city') = 'Frankfurt') = 9800
    AND (SELECT count(*) FROM big_batch WHERE omnibuf_get_uint(payload, '1') = 64502::UBIGINT) = 200
    AND (SELECT sum(len(omnibuf_get_array_text(payload, '7'))) FROM big_batch) = 9800 * 4
    AND (SELECT sum(len(omnibuf_get_array_int(payload, '8'))) FROM big_batch) = 9800 * 6,
    '10,000-row multi-chunk vectorized execution across 5 DuckDB chunks'
);

-- =========================================================================
-- 6. read_omnibuf: raw single file, glob, framed := true, read_omnibuf_framed,
--    and projection pushdown
-- =========================================================================
SELECT assert_true(
    (SELECT count(*) FROM read_omnibuf('testdata/peer_update.field0.obuf')) = 1
    AND (SELECT count(*) FROM read_omnibuf('testdata/*.obuf')) = 4
    AND (SELECT count(*) FROM read_omnibuf('testdata/*.obuf') WHERE omnibuf_valid(payload)) = 4
    AND (SELECT count(*) FROM read_omnibuf('testdata/nonexistent_*.obuf')) = 0,
    'read_omnibuf single file and glob'
);

-- Framed file with 2,500 records generated by test/run_tests.py in __TMP_DIR__/stream.obuf
SELECT assert_true(
    (SELECT count(*) FROM read_omnibuf('__TMP_DIR__/stream.obuf', framed := true)) = 2500
    AND (SELECT min(row_num) FROM read_omnibuf('__TMP_DIR__/stream.obuf', framed := true)) = 0
    AND (SELECT max(row_num) FROM read_omnibuf('__TMP_DIR__/stream.obuf', framed := true)) = 2499
    AND (SELECT count(*) FROM read_omnibuf_framed('__TMP_DIR__/stream.obuf') WHERE omnibuf_get_text(payload, '9.3') = 'Frankfurt') = 2500
    AND (SELECT count(*) FROM read_omnibuf('__TMP_DIR__/stream.obuf', framed := true) WHERE json_extract_string(json, '$.location.city') = 'Frankfurt') = 2500,
    'read_omnibuf framed := true and read_omnibuf_framed across >2048 rows'
);

-- =========================================================================
-- 7. Field #0 cache edge cases: multi-schema, variable paths, inline string
--    lengths (0..16, 32), trailing Field #0 override, and child inline Field #0
-- =========================================================================

-- 7a. Interleaved multi-schema table where 'location.city' maps to different field numbers
CREATE TEMP TABLE multi_schema AS
WITH s1 AS (
    -- Field #0 maps location=field 9, city=field 3 (from golden peer_update)
    SELECT payload AS b FROM golden WHERE filename = 'testdata/peer_update.field0.obuf'
),
s2 AS (
    -- Field #0 maps location=field 1, city=field 1
    SELECT omnibuf_from_json('{"location":{"city":"Kyoto"}}') AS b
),
s3 AS (
    -- Field #0 maps extra=1, location=2, city=2 (after filler=1)
    SELECT omnibuf_from_json('{"extra":1,"location":{"filler":2,"city":"Zurich"}}') AS b
)
SELECT
    i,
    CASE i % 3
        WHEN 0 THEN s1.b
        WHEN 1 THEN s2.b
        ELSE s3.b
    END AS payload,
    CASE i % 3
        WHEN 0 THEN 'Frankfurt'
        WHEN 1 THEN 'Kyoto'
        ELSE 'Zurich'
    END AS expected_city
FROM range(5000) t(i), s1, s2, s3;

SELECT assert_true(
    (SELECT count(*) FROM multi_schema WHERE omnibuf_get_text(payload, 'location.city') = expected_city) = 5000
    AND (SELECT count(*) FROM multi_schema WHERE omnibuf_get_text(payload, 'location.city') = 'Kyoto') = 1667
    AND (SELECT count(*) FROM multi_schema WHERE omnibuf_get_text(payload, 'location.city') = 'Zurich') = 1666
    AND (SELECT count(*) FROM multi_schema WHERE omnibuf_get_text(payload, 'location.city') = 'Frankfurt') = 1667,
    'multi-schema Field #0 cache resolves interleaved schemas accurately'
);

-- 7b. Variable (non-constant) path column across rows
SELECT assert_true(
    (SELECT count(*) FROM multi_schema
     WHERE omnibuf_get_text(payload, CASE WHEN i % 3 = 0 THEN '9.3' ELSE 'location.city' END) = expected_city) = 5000,
    'variable path column works with mixed numeric and named paths'
);

-- 7c. Inline duckdb_string_t boundary test (lengths 0..15 and 32) with equality & GROUP BY
CREATE TEMP TABLE str_lens AS
WITH vals(s) AS (
    VALUES (''), ('a'), ('ab'), ('abc'), ('abcd'), ('abcde'), ('abcdef'),
           ('abcdefg'), ('abcdefgh'), ('abcdefghi'), ('abcdefghij'), ('abcdefghijk'),
           ('abcdefghijkl'), ('abcdefghijklm'), ('abcdefghijklmn'), ('abcdefghijklmno'),
           ('0123456789abcdef0123456789abcdef')
)
SELECT s, omnibuf_from_json('{"v":"' || s || '"}') AS b FROM vals;

SELECT assert_true(
    (SELECT count(*) FROM str_lens WHERE omnibuf_get_text(b, 'v') = s AND strlen(omnibuf_get_text(b, 'v')) = strlen(s)) = 17
    AND (SELECT count(*) FROM (SELECT omnibuf_get_text(b, 'v') AS extracted, count(*) FROM str_lens GROUP BY 1)) = 17,
    'inlined and heap duckdb_string_t lengths 0..15 and 32 match and group accurately'
);

-- 7d. Second trailing Field #0 block in root packet overrides field name mapping
WITH dual_f0 AS (
    -- First packet defines {"a":"first"} (field 1 = "a"); appending second Field #0 renames field 1 = "b"
    SELECT omnibuf_from_json('{"a":"first"}') ||
           omnibuf_splice_clear(omnibuf_from_json('{"b":"second"}'), 1) AS pkt
)
SELECT assert_true(
    omnibuf_get_text(pkt, 'b') = 'first',
    'trailing second Field #0 block triggers fallback and overrides name mapping'
) FROM dual_f0;

-- 7e. Inline Field #0 inside a nested submessage (root has no child SchemaMeta)
WITH child_f0 AS (
    -- Root: field 1 = WireSubMsg whose payload has its own Field #0 {"city":"Osaka"}
    SELECT omnibuf_from_json('{"loc":{}}') AS root_skel,
           omnibuf_from_json('{"city":"Osaka"}') AS inner_msg
),
pkt AS (
    -- Tag for field 1 WireSubMsg = 0x39, length varint (1 byte since inner_msg < 127B), then inner_msg
    SELECT omnibuf_splice_clear(root_skel, 1) ||
           '\x39'::BLOB ||
           unhex(lpad(to_hex(((octet_length(inner_msg) << 1) | 1)::INTEGER), 2, '0')) ||
           inner_msg AS b
    FROM child_f0
)
SELECT assert_true(
    omnibuf_valid(b) = true
    AND omnibuf_get_text(b, 'loc.city') = 'Osaka'
    AND omnibuf_get_text(b, '1.city') = 'Osaka',
    'inline Field #0 inside nested submessage resolves via fallback'
) FROM pkt;

-- =========================================================================
-- 8. External Field #0 schema support (split-metadata storage)
-- =========================================================================

-- 8a. omnibuf_extract_schema, omnibuf_strip_schema, omnibuf_attach_schema round-trip
WITH p AS (
    SELECT payload AS orig FROM golden WHERE filename = 'testdata/peer_update.field0.obuf'
),
sh AS (
    SELECT payload AS shared_orig FROM golden WHERE filename = 'testdata/peer_update.shared.obuf'
),
split AS (
    SELECT
        p.orig,
        sh.shared_orig,
        omnibuf_extract_schema(p.orig) AS sch,
        omnibuf_strip_schema(p.orig) AS body,
        omnibuf_attach_schema(omnibuf_strip_schema(p.orig), omnibuf_extract_schema(p.orig)) AS reattached
    FROM p, sh
)
SELECT
    assert_true(sch IS NOT NULL AND octet_length(sch) > 0, 'extract_schema returns non-empty blob'),
    assert_true(left(hex(sch), 2) = '19', 'extract_schema emits canonical 0x19 Field #0 tag'),
    assert_true(omnibuf_valid(sch) = true, 'extracted schema is valid OmniBuf'),
    assert_true(omnibuf_schema(sch) = omnibuf_schema(orig), 'extracted schema matches original omnibuf_schema'),
    assert_true(omnibuf_valid(body) = true, 'stripped payload is valid OmniBuf'),
    assert_true(omnibuf_schema(body) IS NULL, 'stripped payload has no Field #0'),
    assert_true(octet_length(body) < octet_length(orig), 'stripped payload is smaller than self-describing payload'),
    assert_true(omnibuf_extract_schema(body) IS NULL, 'extract_schema on stripped payload returns NULL'),
    assert_true(omnibuf_strip_schema(body) = body, 'strip_schema on payload without Field #0 is identity'),
    assert_true(omnibuf_valid(reattached) = true, 'attach_schema round-trip validates'),
    assert_true(omnibuf_schema(reattached) = omnibuf_schema(orig), 'attach_schema round-trip preserves omnibuf_schema'),
    assert_true(omnibuf_to_json(reattached) = omnibuf_to_json(orig), 'attach_schema round-trip preserves omnibuf_to_json'),
    -- Attaching new schema to payload that already has Field #0 replaces existing Field #0
    assert_true(omnibuf_to_json(omnibuf_attach_schema(orig, sch)) = omnibuf_to_json(orig), 'attach_schema strips existing Field #0 before attaching'),
    assert_true(octet_length(omnibuf_attach_schema(orig, sch)) = octet_length(reattached), 'attach_schema does not duplicate Field #0'),
    -- NULL / empty schema preservation & edge cases
    assert_true(omnibuf_attach_schema(orig, NULL) = orig, 'attach_schema(payload, NULL) returns payload unchanged'),
    assert_true(omnibuf_attach_schema(orig, NULL::BLOB) = orig, 'attach_schema(payload, NULL::BLOB) returns payload unchanged'),
    assert_true(omnibuf_attach_schema(orig, ''::BLOB) = orig, 'attach_schema(payload, empty) returns payload unchanged'),
    assert_true(omnibuf_attach_schema(NULL::BLOB, sch) IS NULL, 'attach_schema(NULL, schema) returns NULL'),
    assert_true(omnibuf_extract_schema(''::BLOB) IS NULL, 'extract_schema on empty message returns NULL'),
    assert_true(omnibuf_strip_schema(''::BLOB) = ''::BLOB, 'strip_schema on empty message returns empty'),
    assert_true(omnibuf_strip_schema(sch) = ''::BLOB, 'strip_schema on schema-only blob returns empty'),
    assert_true(omnibuf_attach_schema(''::BLOB, sch) = sch, 'attach_schema on empty message returns schema'),
    -- Corrupt / invalid inputs return NULL
    assert_true(omnibuf_extract_schema('\x08'::BLOB) IS NULL, 'extract_schema on corrupt blob returns NULL'),
    assert_true(omnibuf_extract_schema('\x19\x05\x35\x21'::BLOB) IS NULL, 'extract_schema on corrupt Field #0 returns NULL'),
    assert_true(omnibuf_extract_schema('\x01\x01'::BLOB) IS NULL, 'extract_schema on Field #0 WireUint returns NULL'),
    assert_true(omnibuf_strip_schema('\x08'::BLOB) IS NULL, 'strip_schema on corrupt blob returns NULL'),
    assert_true(omnibuf_strip_schema('\x19\x05\x35\x21'::BLOB) IS NULL, 'strip_schema on corrupt Field #0 returns NULL'),
    assert_true(omnibuf_attach_schema('\x08'::BLOB, NULL) IS NULL, 'attach_schema(corrupt, NULL) returns NULL'),
    assert_true(omnibuf_attach_schema('\x08'::BLOB, sch) IS NULL, 'attach_schema(corrupt, valid_schema) returns NULL'),
    assert_true(omnibuf_attach_schema(body, '\x08'::BLOB) IS NULL, 'attach_schema(valid, corrupt_schema) returns NULL'),
    assert_true(omnibuf_attach_schema(body, orig) IS NULL, 'attach_schema rejects schema containing non-Field-#0 fields')
FROM split;

-- Non-leading Field #0 and multiple Field #0 blocks in extract_schema / strip_schema
WITH multi_f0 AS (
    SELECT
        omnibuf_from_json('{"field_1":"val1"}', false) AS f1,
        omnibuf_extract_schema(omnibuf_from_json('{"a":"x"}')) AS s_a,
        omnibuf_extract_schema(omnibuf_from_json('{"b":"y","c":"z"}')) AS s_bc,
        omnibuf_from_json('{"field_2":"val2"}', false) AS f2
),
assembled AS (
    -- Non-leading Field #0 followed by second Field #0: f1 || s_a || f2 || s_bc
    SELECT
        f1 || s_a || f2 || s_bc AS pkt,
        f1 || f2 AS expected_stripped,
        s_a || s_bc AS expected_schema
    FROM multi_f0
)
SELECT
    assert_true(omnibuf_valid(pkt) = true, 'multi non-leading Field #0 packet valid'),
    assert_true(omnibuf_strip_schema(pkt) = expected_stripped, 'strip_schema strips non-leading & multiple Field #0 blocks preserving wire order'),
    assert_true(omnibuf_extract_schema(pkt) = expected_schema, 'extract_schema concatenates multiple Field #0 blocks in canonical format'),
    assert_true(omnibuf_get_text(expected_stripped, 'b', expected_schema) = 'val1', 'multi-block external schema resolves merged names (b -> 1)'),
    assert_true(omnibuf_get_text(expected_stripped, 'c', expected_schema) = 'val2', 'multi-block external schema resolves merged names (c -> 2)'),
    assert_true(omnibuf_to_json(expected_stripped, expected_schema) = omnibuf_to_json(pkt), 'to_json(payload, multi_block_schema) matches inline to_json')
FROM assembled;

-- 8b. All 10 3-arg getters + 2-arg omnibuf_to_json on compact stripped payloads
WITH p AS (
    SELECT
        payload AS orig,
        omnibuf_extract_schema(payload) AS sch,
        omnibuf_strip_schema(payload) AS body
    FROM golden WHERE filename = 'testdata/peer_update.field0.obuf'
)
SELECT
    assert_true(omnibuf_get_uint(body, 'asn', sch) = 64512::UBIGINT, '3-arg get_uint asn'),
    assert_true(omnibuf_get_text(body, 'router_id', sch) = 'edge-rtr-fra01.core.backbone.net', '3-arg get_text router_id'),
    assert_true(omnibuf_get_bool(body, 'active', sch) = true, '3-arg get_bool active'),
    assert_true(omnibuf_get_int(body, 'rssi_dbm', sch) = -62, '3-arg get_int rssi_dbm'),
    assert_true(abs(omnibuf_get_float(body, 'cpu_load', sch) - 0.42875) < 1e-6, '3-arg get_float cpu_load'),
    assert_true(omnibuf_get_text(body, 'location.city', sch) = 'Frankfurt', '3-arg get_text location.city'),
    assert_true(omnibuf_get_text(body, '9.city', sch) = 'Frankfurt', '3-arg get_text mixed 9.city'),
    assert_true(omnibuf_get_text(body, 'location.3', sch) = 'Frankfurt', '3-arg get_text mixed location.3'),
    assert_true(omnibuf_get_text(body, '9.3', sch) = 'Frankfurt', '3-arg get_text numeric 9.3'),
    assert_true(omnibuf_get_uint(body, 'location.rack', sch) = 42::UBIGINT, '3-arg get_uint nested'),
    assert_true(omnibuf_valid(omnibuf_get_submsg(body, 'location', sch)) = true, '3-arg get_submsg valid'),
    assert_true(omnibuf_get_text(omnibuf_get_submsg(body, 'location', sch), '3') = 'Frankfurt', '3-arg get_submsg content'),
    assert_true(omnibuf_wire_type(body, 'location.city', sch) = 'string', '3-arg wire_type nested'),
    assert_true(omnibuf_wire_type(body, 'tags', sch) = 'array', '3-arg wire_type array'),
    assert_true(omnibuf_get_array_text(body, 'tags', sch) = ['tier1', 'ebgp', 'eu-central', 'ixp-de-cix'], '3-arg get_array_text'),
    assert_true(omnibuf_get_array_int(body, 'prefixes', sch) = [167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040], '3-arg get_array_int'),
    assert_true(omnibuf_to_json(body, sch) = omnibuf_to_json(orig), '2-arg to_json(stripped, schema) matches 1-arg to_json(orig)')
FROM p;

WITH a AS (
    SELECT
        payload AS orig,
        omnibuf_extract_schema(payload) AS sch,
        omnibuf_strip_schema(payload) AS body
    FROM golden WHERE filename = 'testdata/all_wire_types.field0.obuf'
)
SELECT
    assert_true(omnibuf_get_uint(body, 'u32', sch) = 64512::UBIGINT, '3-arg all_wire_types u32'),
    assert_true(omnibuf_get_int(body, 's64', sch) = -123456789, '3-arg all_wire_types s64'),
    assert_true(omnibuf_get_bool(body, 'flag_false', sch) = false, '3-arg all_wire_types flag_false'),
    assert_true(omnibuf_get_bool(body, 'flag_true', sch) = true, '3-arg all_wire_types flag_true'),
    assert_true(abs(omnibuf_get_float(body, 'f32', sch) - 2.5) < 1e-6, '3-arg all_wire_types f32'),
    assert_true(abs(omnibuf_get_float(body, 'f64', sch) - 3.141592653589793) < 1e-12, '3-arg all_wire_types f64'),
    assert_true(omnibuf_get_text(body, 'title', sch) = 'omnibuf-golden-v2', '3-arg all_wire_types title'),
    assert_true(omnibuf_get_bytes(body, 'raw_bytes', sch) = '\xCA\xFE\xBA\xBE'::BLOB, '3-arg all_wire_types raw_bytes'),
    assert_true(omnibuf_get_text(body, 'primary.label', sch) = 'primary-sub', '3-arg all_wire_types primary.label'),
    assert_true(omnibuf_get_array_int(body, 's64_arr', sch) = [-8192, -1, 0, 1, 8192], '3-arg all_wire_types s64_arr'),
    assert_true(omnibuf_get_array_text(body, 'tags', sch) = ['alpha', 'beta', 'gamma'], '3-arg all_wire_types tags'),
    assert_true(omnibuf_wire_type(body, 'raw_bytes', sch) = 'bytes', '3-arg all_wire_types wire_type bytes'),
    assert_true(omnibuf_to_json(body, sch) = omnibuf_to_json(orig), '2-arg all_wire_types to_json matches')
FROM a;

-- 8c. Precedence, NULL fallback, inline Field #0 override, and invalid/corrupt schema
WITH base AS (
    SELECT
        payload AS f0_pkt,
        omnibuf_extract_schema(payload) AS sch,
        omnibuf_strip_schema(payload) AS compact
    FROM golden WHERE filename = 'testdata/peer_update.field0.obuf'
),
override_case AS (
    -- External schema maps 1->"old_a", 2->"kept_b"
    -- Payload has inline Field #0 mapping 1->"new_a", plus field 1="hello", field 2="world"
    SELECT
        omnibuf_extract_schema(omnibuf_from_json('{"old_a":"x","kept_b":"y"}')) AS ext_sch,
        omnibuf_from_json('{"new_a":"hello"}') || omnibuf_from_json('{"field_2":"world"}', false) AS inline_pkt
)
SELECT
    -- NULL schema gracefully falls back to 2-arg / 1-arg behavior (special NULL handling!)
    assert_true(omnibuf_get_text(f0_pkt, 'location.city', NULL) = 'Frankfurt', '3-arg NULL schema falls back to inline Field #0'),
    assert_true(omnibuf_get_text(f0_pkt, 'location.city', NULL::BLOB) = 'Frankfurt', '3-arg NULL::BLOB schema falls back to inline Field #0'),
    assert_true(omnibuf_get_text(compact, '9.3', NULL) = 'Frankfurt', '3-arg NULL schema numeric path works on compact payload'),
    assert_true(omnibuf_get_text(compact, 'location.city', NULL) IS NULL, '3-arg NULL schema named path on compact payload is NULL'),
    assert_true(omnibuf_get_text(f0_pkt, 'location.city', ''::BLOB) = 'Frankfurt', '3-arg empty schema falls back to inline Field #0'),
    assert_true(omnibuf_to_json(f0_pkt, NULL) = omnibuf_to_json(f0_pkt), '2-arg to_json(pkt, NULL) falls back to 1-arg'),
    assert_true(omnibuf_to_json(compact, NULL) = omnibuf_to_json(compact), '2-arg to_json(compact, NULL) falls back to 1-arg'),
    -- Inline Field #0 overrides external schema while preserving non-overridden external fields
    assert_true(omnibuf_get_text(inline_pkt, 'new_a', ext_sch) = 'hello', 'inline Field #0 overrides external schema name'),
    assert_true(omnibuf_get_text(inline_pkt, 'old_a', ext_sch) IS NULL, 'overridden external field name no longer resolves'),
    assert_true(omnibuf_get_text(inline_pkt, 'kept_b', ext_sch) = 'world', 'non-overridden external schema field still resolves alongside inline Field #0'),
    assert_true(json_extract_string(omnibuf_to_json(inline_pkt, ext_sch), '$.new_a') = 'hello'
                AND json_extract_string(omnibuf_to_json(inline_pkt, ext_sch), '$.kept_b') = 'world',
                '2-arg to_json merges inline Field #0 on top of external schema'),
    -- Invalid / corrupt external schema returns NULL across all functions (even for numeric paths!)
    assert_true(omnibuf_get_text(compact, 'location.city', '\x08'::BLOB) IS NULL, 'corrupt schema named path returns NULL'),
    assert_true(omnibuf_get_text(compact, '9.3', '\x08'::BLOB) IS NULL, 'corrupt schema numeric path returns NULL'),
    assert_true(omnibuf_get_text(compact, 'location.city', f0_pkt) IS NULL, 'non-Field-#0 full packet as schema returns NULL'),
    assert_true(omnibuf_get_text(compact, '9.3', f0_pkt) IS NULL, 'non-Field-#0 full packet as schema numeric path returns NULL'),
    assert_true(omnibuf_get_text(compact, 'location.city', '\x19\x05\x35\x21'::BLOB) IS NULL, 'corrupt inner SchemaMeta returns NULL'),
    assert_true(omnibuf_get_submsg(compact, 'location', '\x08'::BLOB) IS NULL, '3-arg get_submsg corrupt schema returns NULL'),
    assert_true(omnibuf_get_array_text(compact, 'tags', '\x08'::BLOB) IS NULL, '3-arg get_array_text corrupt schema returns NULL'),
    assert_true(omnibuf_get_array_int(compact, 'prefixes', '\x08'::BLOB) IS NULL, '3-arg get_array_int corrupt schema returns NULL'),
    assert_true(omnibuf_wire_type(compact, 'location.city', '\x08'::BLOB) IS NULL, '3-arg wire_type corrupt schema returns NULL'),
    assert_true(omnibuf_to_json(compact, '\x08'::BLOB) IS NULL, '2-arg to_json corrupt schema returns NULL'),
    assert_true(omnibuf_to_json(compact, f0_pkt) IS NULL, '2-arg to_json non-Field-#0 schema returns NULL'),
    -- NULL payload / NULL path propagation
    assert_true(omnibuf_get_text(NULL::BLOB, 'location.city', sch) IS NULL, '3-arg NULL payload returns NULL'),
    assert_true(omnibuf_get_text(compact, NULL::VARCHAR, sch) IS NULL, '3-arg NULL path returns NULL'),
    assert_true(omnibuf_to_json(NULL::BLOB, sch) IS NULL, '2-arg to_json NULL payload returns NULL')
FROM base, override_case;

-- 8d. Multi-schema interleaved split table (> 2 chunks: 5,000 rows, varying schemas, NULLs, overrides, corrupt)
CREATE TEMP TABLE split_multi_schema AS
WITH s1 AS (
    SELECT
        payload AS full_pkt,
        omnibuf_extract_schema(payload) AS sch,
        omnibuf_strip_schema(payload) AS body
    FROM golden WHERE filename = 'testdata/peer_update.field0.obuf'
),
s2 AS (
    SELECT
        omnibuf_extract_schema(b) AS sch,
        omnibuf_strip_schema(b) AS body
    FROM (SELECT omnibuf_from_json('{"location":{"city":"Kyoto"}}') AS b)
),
s3 AS (
    SELECT
        omnibuf_extract_schema(b) AS sch,
        omnibuf_strip_schema(b) AS body
    FROM (SELECT omnibuf_from_json('{"extra":1,"location":{"filler":2,"city":"Zurich"}}') AS b)
)
SELECT
    i,
    CASE i % 5
        WHEN 0 THEN s1.sch
        WHEN 1 THEN s2.sch
        WHEN 2 THEN s3.sch
        WHEN 3 THEN NULL::BLOB        -- NULL schema fallback to inline Field #0 in payload
        ELSE '\x08\xFF'::BLOB         -- corrupt schema -> must return NULL
    END AS schema,
    CASE i % 5
        WHEN 0 THEN s1.body
        WHEN 1 THEN s2.body
        WHEN 2 THEN s3.body
        WHEN 3 THEN s1.full_pkt
        ELSE s1.body
    END AS payload,
    CASE i % 5
        WHEN 0 THEN 'Frankfurt'
        WHEN 1 THEN 'Kyoto'
        WHEN 2 THEN 'Zurich'
        WHEN 3 THEN 'Frankfurt'
        ELSE NULL
    END AS expected_city
FROM range(5000) t(i), s1, s2, s3;

SELECT assert_true(
    (SELECT count(*) FROM split_multi_schema WHERE omnibuf_get_text(payload, 'location.city', schema) = expected_city) = 4000
    AND (SELECT count(*) FROM split_multi_schema WHERE omnibuf_get_text(payload, 'location.city', schema) IS NULL) = 1000
    AND (SELECT count(*) FROM split_multi_schema WHERE omnibuf_get_text(payload, 'location.city', schema) = 'Frankfurt') = 2000
    AND (SELECT count(*) FROM split_multi_schema WHERE omnibuf_get_text(payload, 'location.city', schema) = 'Kyoto') = 1000
    AND (SELECT count(*) FROM split_multi_schema WHERE omnibuf_get_text(payload, 'location.city', schema) = 'Zurich') = 1000
    AND (SELECT count(*) FROM split_multi_schema WHERE json_extract_string(omnibuf_to_json(payload, schema), '$.location.city') = expected_city) = 4000
    AND (SELECT count(*) FROM split_multi_schema WHERE omnibuf_to_json(payload, schema) IS NULL) = 1000
    AND (SELECT count(*) FROM split_multi_schema
         WHERE omnibuf_get_text(payload, CASE WHEN i % 5 = 0 THEN '9.3' ELSE 'location.city' END, schema) = expected_city) = 4000,
    '5,000-row multi-schema interleaved split table resolves varying schemas, NULL fallbacks, and corrupt schemas accurately'
);

SELECT 'ALL_SQL_ASSERTIONS_PASSED' AS status;
