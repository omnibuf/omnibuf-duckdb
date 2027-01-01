#!/usr/bin/env python3
"""1,000,000-row analytical & storage benchmark: omnibuf-duckdb vs protoduck (Protobuf) vs DuckDB JSON."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


PEER_PROTO = """syntax = "proto3";
package omnibuf.bench;

message Location {
  string region = 1;
  string datacenter = 2;
  string city = 3;
  uint32 rack = 4;
  float latitude = 5;
  float longitude = 6;
}

message Neighbor {
  uint32 peer_asn = 1;
  string router = 2;
  uint32 latency_us = 3;
  bool established = 4;
}

message PeerUpdate {
  uint32 asn = 1;
  string router_id = 2;
  bool active = 3;
  uint64 uptime_sec = 4;
  sint32 rssi_dbm = 5;
  double cpu_load = 6;
  repeated string tags = 7;
  repeated uint32 prefixes = 8;
  Location location = 9;
  repeated Neighbor neighbors = 10;
  uint64 sequence = 11;
}
"""


def _pb_varint(n: int) -> bytes:
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _pb_zigzag32(n: int) -> int:
    return (n << 1) ^ (n >> 31) if n >= 0 else ((-n) << 1) - 1


def _pb_ld(field: int, data: bytes) -> bytes:
    return _pb_varint((field << 3) | 2) + _pb_varint(len(data)) + data


def encode_peer_protobuf_prefix(city: str) -> bytes:
    """Encode PeerUpdate fields 1..10 in Protobuf wire format (field 11 appended per row)."""
    loc = (
        _pb_ld(1, b"eu-central-1")
        + _pb_ld(2, b"FRA-Equinix-FR5")
        + _pb_ld(3, city.encode("utf-8"))
        + _pb_varint((4 << 3) | 0)
        + _pb_varint(42)
        + _pb_varint((5 << 3) | 5)
        + struct.pack("<f", 50.1109)
        + _pb_varint((6 << 3) | 5)
        + struct.pack("<f", 8.6821)
    )
    nbrs = [
        (3356, b"ae0.fra1.level3.net", 850, True),
        (1299, b"ffm-b5-link.telia.net", 920, True),
        (174, b"be2040.ccr41.fra03.atlas.cogentco.com", 1120, True),
        (2914, b"ae-12.r24.frnkge08.de.bb.gin.ntt.net", 980, False),
    ]
    out = bytearray()
    out += _pb_varint((1 << 3) | 0) + _pb_varint(64512)
    out += _pb_ld(2, b"edge-rtr-fra01.core.backbone.net")
    out += _pb_varint((3 << 3) | 0) + _pb_varint(1)
    out += _pb_varint((4 << 3) | 0) + _pb_varint(1849203)
    out += _pb_varint((5 << 3) | 0) + _pb_varint(_pb_zigzag32(-62))
    out += _pb_varint((6 << 3) | 1) + struct.pack("<d", 0.42875)
    for t in (b"tier1", b"ebgp", b"eu-central", b"ixp-de-cix"):
        out += _pb_ld(7, t)
    packed = b"".join(
        _pb_varint(p)
        for p in (167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040)
    )
    out += _pb_ld(8, packed)
    out += _pb_ld(9, loc)
    for asn, rtr, lat, est in nbrs:
        nb = (
            _pb_varint((1 << 3) | 0)
            + _pb_varint(asn)
            + _pb_ld(2, rtr)
            + _pb_varint((3 << 3) | 0)
            + _pb_varint(lat)
        )
        if est:
            nb += _pb_varint((4 << 3) | 0) + _pb_varint(1)
        out += _pb_ld(10, nb)
    return bytes(out)


def has_protoduck(duckdb_bin: str, cwd: Path) -> bool:
    res = subprocess.run(
        [duckdb_bin, "-c", "LOAD protoduck;"],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def find_duckdb() -> str:
    env_bin = os.environ.get("DUCKDB_BIN")
    if env_bin:
        return env_bin
    for candidate in (
        shutil.which("duckdb"),
        os.path.expanduser("~/.local/share/mise/shims/duckdb"),
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    raise RuntimeError("duckdb binary not found; set DUCKDB_BIN or install duckdb")


def run_duckdb(duckdb_bin: str, db_path: Path, sql: str, cwd: Path) -> str:
    res = subprocess.run(
        [duckdb_bin, "-unsigned", "-csv", "-noheader", str(db_path), "-c", sql],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"DuckDB command failed (rc={res.returncode}):\nSTDERR:\n{res.stderr}\nSTDOUT:\n{res.stdout}"
        )
    return res.stdout.strip()


def time_query_ms(
    duckdb_bin: str,
    db_path: Path,
    ext_path: Path,
    query: str,
    cwd: Path,
    runs: int,
    extra_setup: list[str] | None = None,
) -> tuple[float, list[float], str]:
    script_lines = [
        f"LOAD '{ext_path}';",
    ]
    if extra_setup:
        script_lines.extend(extra_setup)
    script_lines.extend([
        f"{query};",  # warmup
        ".timer on",
    ])
    for _ in range(runs):
        script_lines.append(f"{query};")
    script = "\n".join(script_lines) + "\n"

    res = subprocess.run(
        [duckdb_bin, "-unsigned", "-csv", "-noheader", str(db_path)],
        input=script,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"DuckDB timed query failed (rc={res.returncode}):\nSTDERR:\n{res.stderr}\nSTDOUT:\n{res.stdout}"
        )

    times_ms: list[float] = []
    combined = res.stdout + "\n" + res.stderr
    for line in combined.splitlines():
        if line.startswith("Run Time (s): real "):
            parts = line.split()
            real_s = float(parts[4])
            times_ms.append(round(real_s * 1000.0, 3))

    if len(times_ms) != runs:
        raise RuntimeError(
            f"Expected {runs} timer readings, got {len(times_ms)}. Output:\n{combined}"
        )

    lines = [
        ln
        for ln in res.stdout.splitlines()
        if ln.strip() and not ln.startswith("Run Time (s):")
    ]
    last_result = lines[-1] if lines else ""
    return round(statistics.median(times_ms), 3), times_ms, last_result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 1M-row omnibuf-duckdb benchmarks")
    parser.add_argument("--extension", default="build/omnibuf.duckdb_extension")
    parser.add_argument("--rows", type=int, default=1_000_000)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--out", default="testdata/benchmarks.json")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    ext_path = (repo_root / args.extension).resolve()
    duckdb_bin = find_duckdb()

    duckdb_ver = subprocess.run(
        [duckdb_bin, "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    protoduck_available = has_protoduck(duckdb_bin, repo_root)
    print(f"DuckDB:    {duckdb_ver}")
    print(f"protoduck: {'available' if protoduck_available else 'not installed (skipping)'}")
    print(f"Rows:      {args.rows:,} | Runs per query: {args.runs}")

    cities = [
        "Frankfurt",
        "Tokyo",
        "Ashburn",
        "London",
        "Singapore",
        "Amsterdam",
        "Sydney",
        "SaoPaulo",
    ]

    with tempfile.TemporaryDirectory(prefix="omnibuf_duckdb_bench_") as tmp_dir:
        tmp = Path(tmp_dir)
        db_bench = tmp / "bench.db"
        db_obuf_shared = tmp / "storage_omnibuf_shared.db"
        db_obuf_field0 = tmp / "storage_omnibuf_field0.db"
        db_obuf_split = tmp / "storage_omnibuf_split.db"
        db_json = tmp / "storage_json.db"
        db_protobuf = tmp / "storage_protobuf.db"

        pb_values = ", ".join(
            f"({idx}, from_hex('{encode_peer_protobuf_prefix(city).hex()}'))"
            for idx, city in enumerate(cities)
        )
        pb_setup_sql = ""
        if protoduck_available:
            pb_setup_sql = f"""
LOAD protoduck;
SELECT proto_schema_add($proto${PEER_PROTO}$proto$);

CREATE TEMP TABLE pb_variants(idx INT, pb_prefix BLOB);
INSERT INTO pb_variants VALUES {pb_values};

-- Field 11 tag (0x58) + 5-byte LEB128 varint for 9876543210 + i (fits in 34 bits for 1M rows)
CREATE TABLE events_protobuf AS
WITH seq AS (
    SELECT i, (9876543210::UBIGINT + i::UBIGINT) AS s
    FROM range({args.rows}) t(i)
)
SELECT
    seq.i AS id,
    v.pb_prefix || from_hex(
        '58'
        || lpad(to_hex(((seq.s & 127) | 128)::UTINYINT), 2, '0')
        || lpad(to_hex((((seq.s >> 7) & 127) | 128)::UTINYINT), 2, '0')
        || lpad(to_hex((((seq.s >> 14) & 127) | 128)::UTINYINT), 2, '0')
        || lpad(to_hex((((seq.s >> 21) & 127) | 128)::UTINYINT), 2, '0')
        || lpad(to_hex(((seq.s >> 28) & 127)::UTINYINT), 2, '0')
    ) AS payload
FROM seq
JOIN pb_variants v ON v.idx = (seq.i % 8);
"""

        # Extract the exact Field #0 SchemaMeta prefix from peer_update.field0.obuf
        # by clearing data fields 1..11, then prepend it to each city variant so both
        # numeric ('9.3') and named ('location.city') paths resolve identically.
        # Every row also gets a unique sequence number (field 11) so all 1M rows are distinct.
        setup_sql = f"""
LOAD '{ext_path}';

CREATE TEMP TABLE city_variants AS
WITH raw_f0 AS (
    SELECT payload AS b FROM read_omnibuf('testdata/peer_update.field0.obuf')
),
f0_prefix AS (
    SELECT omnibuf_splice_clear(
             omnibuf_splice_clear(
               omnibuf_splice_clear(
                 omnibuf_splice_clear(
                   omnibuf_splice_clear(
                     omnibuf_splice_clear(
                       omnibuf_splice_clear(
                         omnibuf_splice_clear(
                           omnibuf_splice_clear(
                             omnibuf_splice_clear(
                               omnibuf_splice_clear(b, 1),
                             2),
                           3),
                         4),
                       5),
                     6),
                   7),
                 8),
               9),
             10),
           11) AS hdr
    FROM raw_f0
),
raw_sh AS (
    SELECT payload AS b FROM read_omnibuf('testdata/peer_update.shared.obuf')
),
cities(idx, city_name) AS (
    VALUES (0, 'Frankfurt'), (1, 'Tokyo'), (2, 'Ashburn'), (3, 'London'),
           (4, 'Singapore'), (5, 'Amsterdam'), (6, 'Sydney'), (7, 'SaoPaulo')
),
built AS (
    SELECT
        idx,
        city_name,
        omnibuf_from_json(
            replace(omnibuf_to_json(raw_sh.b), '"Frankfurt"', '"' || city_name || '"'),
            false
        ) AS obuf_shared,
        replace(omnibuf_to_json(raw_f0.b), '"Frankfurt"', '"' || city_name || '"') AS json_text
    FROM cities, raw_f0, raw_sh
)
SELECT
    b.idx,
    b.city_name,
    b.obuf_shared,
    f.hdr || b.obuf_shared AS obuf_field0,
    b.json_text
FROM built b, f0_prefix f;

-- Sanity check: all 8 variants validate and resolve both numeric & Field #0 paths
SELECT count(*) FROM city_variants
WHERE omnibuf_valid(obuf_shared)
  AND omnibuf_valid(obuf_field0)
  AND omnibuf_get_text(obuf_shared, '9.3') = city_name
  AND omnibuf_get_text(obuf_field0, '9.3') = city_name
  AND omnibuf_get_text(obuf_field0, 'location.city') = city_name
  AND omnibuf_get_text(omnibuf_strip_schema(obuf_field0), 'location.city', omnibuf_extract_schema(obuf_field0)) = city_name
  AND json_extract_string(json_text, '$.location.city') = city_name;

CREATE TABLE events_obuf_shared AS
SELECT
    i AS id,
    omnibuf_splice_uint(v.obuf_shared, 11, (9876543210 + i)::UBIGINT) AS payload
FROM range({args.rows}) t(i)
JOIN city_variants v ON v.idx = (i % 8);

CREATE TABLE events_obuf_field0 AS
SELECT
    i AS id,
    omnibuf_splice_uint(v.obuf_field0, 11, (9876543210 + i)::UBIGINT) AS payload
FROM range({args.rows}) t(i)
JOIN city_variants v ON v.idx = (i % 8);

CREATE TABLE events_obuf_split AS
SELECT
    i AS id,
    omnibuf_extract_schema(v.obuf_field0) AS schema,
    omnibuf_splice_uint(omnibuf_strip_schema(v.obuf_field0), 11, (9876543210 + i)::UBIGINT) AS payload
FROM range({args.rows}) t(i)
JOIN city_variants v ON v.idx = (i % 8);

CREATE TABLE events_json AS
SELECT
    i AS id,
    replace(v.json_text, '9876543210', (9876543210 + i)::VARCHAR) AS payload
FROM range({args.rows}) t(i)
JOIN city_variants v ON v.idx = (i % 8);
{pb_setup_sql}
CHECKPOINT;
"""
        print("Materializing 1,000,000 unique-row benchmark tables...")
        t0 = time.perf_counter()
        out = run_duckdb(duckdb_bin, db_bench, setup_sql, repo_root)
        if out.splitlines()[0] != "8":
            raise RuntimeError(f"Expected 8 verified city variants, got: {out!r}")
        print(f"Materialized in {time.perf_counter() - t0:.2f}s")

        # Measure raw uncompressed payload bytes across 1M rows
        sizes_csv = run_duckdb(
            duckdb_bin,
            db_bench,
            f"""
SELECT
    (SELECT sum(octet_length(payload))::BIGINT FROM events_obuf_shared),
    (SELECT sum(octet_length(payload))::BIGINT FROM events_obuf_field0),
    (SELECT sum(strlen(payload))::BIGINT FROM events_json),
    {("(SELECT sum(octet_length(payload))::BIGINT FROM events_protobuf)" if protoduck_available else "0::BIGINT")};
""",
            repo_root,
        )
        raw_shared_bytes, raw_field0_bytes, raw_json_bytes, raw_protobuf_bytes = [
            int(x) for x in sizes_csv.split(",")
        ]

        # Measure on-disk DuckDB file sizes for isolated single-table DBs
        storage_targets = [
            ("events_obuf_shared", "payload", db_obuf_shared),
            ("events_obuf_field0", "payload", db_obuf_field0),
            ("events_obuf_split", "schema, payload", db_obuf_split),
            ("events_json", "payload", db_json),
        ]
        if protoduck_available:
            storage_targets.append(("events_protobuf", "payload", db_protobuf))
        for src_tbl, cols, dst_db in storage_targets:
            run_duckdb(
                duckdb_bin,
                dst_db,
                f"ATTACH '{db_bench}' AS src (READ_ONLY); CREATE TABLE t AS SELECT {cols} FROM src.{src_tbl}; DETACH src; CHECKPOINT;",
                repo_root,
            )

        disk_shared_bytes = db_obuf_shared.stat().st_size
        disk_field0_bytes = db_obuf_field0.stat().st_size
        disk_split_bytes = db_obuf_split.stat().st_size
        disk_json_bytes = db_json.stat().st_size
        disk_protobuf_bytes = db_protobuf.stat().st_size if protoduck_available else None

        # Run analytical queries (1M rows each)
        queries: dict[str, tuple[str, list[str] | None]] = {
            "filter_count_omnibuf_numeric": (
                "SELECT count(*) FROM events_obuf_shared WHERE omnibuf_get_text(payload, '9.3') = 'Frankfurt'",
                None,
            ),
            "filter_count_omnibuf_field0_numeric": (
                "SELECT count(*) FROM events_obuf_field0 WHERE omnibuf_get_text(payload, '9.3') = 'Frankfurt'",
                None,
            ),
            "filter_count_omnibuf_field0_named": (
                "SELECT count(*) FROM events_obuf_field0 WHERE omnibuf_get_text(payload, 'location.city') = 'Frankfurt'",
                None,
            ),
            "filter_count_omnibuf_split_named": (
                "SELECT count(*) FROM events_obuf_split WHERE omnibuf_get_text(payload, 'location.city', schema) = 'Frankfurt'",
                None,
            ),
            "filter_count_json_extract_string": (
                "SELECT count(*) FROM events_json WHERE json_extract_string(payload, '$.location.city') = 'Frankfurt'",
                None,
            ),
            "group_by_omnibuf_numeric": (
                "SELECT omnibuf_get_text(payload, '9.3') AS city, count(*) AS cnt FROM events_obuf_shared GROUP BY 1 ORDER BY 1",
                None,
            ),
            "group_by_omnibuf_field0_numeric": (
                "SELECT omnibuf_get_text(payload, '9.3') AS city, count(*) AS cnt FROM events_obuf_field0 GROUP BY 1 ORDER BY 1",
                None,
            ),
            "group_by_omnibuf_field0_named": (
                "SELECT omnibuf_get_text(payload, 'location.city') AS city, count(*) AS cnt FROM events_obuf_field0 GROUP BY 1 ORDER BY 1",
                None,
            ),
            "group_by_omnibuf_split_named": (
                "SELECT omnibuf_get_text(payload, 'location.city', schema) AS city, count(*) AS cnt FROM events_obuf_split GROUP BY 1 ORDER BY 1",
                None,
            ),
            "group_by_json_extract_string": (
                "SELECT json_extract_string(payload, '$.location.city') AS city, count(*) AS cnt FROM events_json GROUP BY 1 ORDER BY 1",
                None,
            ),
        }
        if protoduck_available:
            pb_extra = [
                "LOAD protoduck;",
                f"SELECT proto_schema_add($proto${PEER_PROTO}$proto$);",
            ]
            queries["filter_count_protoduck_protobuf"] = (
                "SELECT count(*) FROM events_protobuf WHERE proto_get(payload, 'omnibuf.bench.PeerUpdate', 'location.city') = 'Frankfurt'",
                pb_extra,
            )
            queries["group_by_protoduck_protobuf"] = (
                "SELECT proto_get(payload, 'omnibuf.bench.PeerUpdate', 'location.city') AS city, count(*) AS cnt FROM events_protobuf GROUP BY 1 ORDER BY 1",
                pb_extra,
            )

        query_results = {}
        for name, (q, extra_setup) in queries.items():
            med_ms, all_ms, sample_out = time_query_ms(
                duckdb_bin, db_bench, ext_path, q, repo_root, args.runs, extra_setup
            )
            print(f"  {name:38s}: {med_ms:8.2f} ms  (runs: {all_ms})")
            query_results[name] = {
                "median_ms": med_ms,
                "runs_ms": all_ms,
                "rows_per_sec": round(args.rows / (med_ms / 1000.0)),
                "sample_output": sample_out,
            }

        speedup_filter = round(
            query_results["filter_count_json_extract_string"]["median_ms"]
            / query_results["filter_count_omnibuf_numeric"]["median_ms"],
            2,
        )
        speedup_group = round(
            query_results["group_by_json_extract_string"]["median_ms"]
            / query_results["group_by_omnibuf_numeric"]["median_ms"],
            2,
        )
        speedup_filter_pb = (
            round(
                query_results["filter_count_protoduck_protobuf"]["median_ms"]
                / query_results["filter_count_omnibuf_numeric"]["median_ms"],
                2,
            )
            if protoduck_available
            else None
        )
        speedup_group_pb = (
            round(
                query_results["group_by_protoduck_protobuf"]["median_ms"]
                / query_results["group_by_omnibuf_numeric"]["median_ms"],
                2,
            )
            if protoduck_available
            else None
        )

        # Verify expected row count (125,000 for Frankfurt out of 1,000,000)
        expected_cnt = str(args.rows // len(cities))
        filter_keys = [
            "filter_count_omnibuf_numeric",
            "filter_count_omnibuf_field0_numeric",
            "filter_count_omnibuf_field0_named",
            "filter_count_omnibuf_split_named",
            "filter_count_json_extract_string",
        ]
        if protoduck_available:
            filter_keys.append("filter_count_protoduck_protobuf")
        for k in filter_keys:
            got = query_results[k]["sample_output"]
            if got != expected_cnt:
                raise RuntimeError(
                    f"Result mismatch for {k}: got {got}, expected {expected_cnt}"
                )

        uncompressed_storage = {
            "omnibuf_shared": raw_shared_bytes,
            "omnibuf_field0": raw_field0_bytes,
            "json": raw_json_bytes,
            "omnibuf_shared_vs_json_ratio": round(raw_shared_bytes / raw_json_bytes, 3),
            "omnibuf_field0_vs_json_ratio": round(raw_field0_bytes / raw_json_bytes, 3),
        }
        avg_row_storage = {
            "omnibuf_shared": round(raw_shared_bytes / args.rows, 1),
            "omnibuf_field0": round(raw_field0_bytes / args.rows, 1),
            "json": round(raw_json_bytes / args.rows, 1),
        }
        disk_storage = {
            "omnibuf_shared": disk_shared_bytes,
            "omnibuf_field0": disk_field0_bytes,
            "omnibuf_split": disk_split_bytes,
            "json": disk_json_bytes,
            "omnibuf_shared_vs_json_ratio": round(disk_shared_bytes / disk_json_bytes, 3),
            "omnibuf_field0_vs_json_ratio": round(disk_field0_bytes / disk_json_bytes, 3),
            "omnibuf_split_vs_json_ratio": round(disk_split_bytes / disk_json_bytes, 3),
        }
        summary = {
            "filter_speedup_omnibuf_numeric_vs_json": speedup_filter,
            "group_by_speedup_omnibuf_numeric_vs_json": speedup_group,
            "filter_speedup_omnibuf_split_vs_json": round(
                query_results["filter_count_json_extract_string"]["median_ms"]
                / query_results["filter_count_omnibuf_split_named"]["median_ms"],
                2,
            ),
            "group_by_speedup_omnibuf_split_vs_json": round(
                query_results["group_by_json_extract_string"]["median_ms"]
                / query_results["group_by_omnibuf_split_named"]["median_ms"],
                2,
            ),
            "uncompressed_size_reduction_pct": round(
                (1.0 - raw_shared_bytes / raw_json_bytes) * 100.0, 1
            ),
            "duckdb_file_size_reduction_pct": round(
                (1.0 - disk_shared_bytes / disk_json_bytes) * 100.0, 1
            ),
            "duckdb_file_size_reduction_split_pct": round(
                (1.0 - disk_split_bytes / disk_json_bytes) * 100.0, 1
            ),
        }
        if protoduck_available and disk_protobuf_bytes is not None:
            uncompressed_storage["protobuf"] = raw_protobuf_bytes
            avg_row_storage["protobuf"] = round(raw_protobuf_bytes / args.rows, 1)
            disk_storage["protobuf"] = disk_protobuf_bytes
            summary["filter_speedup_omnibuf_numeric_vs_protoduck"] = speedup_filter_pb
            summary["group_by_speedup_omnibuf_numeric_vs_protoduck"] = speedup_group_pb

        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "duckdb_version": duckdb_ver,
            "platform": f"{platform.system().lower()}_{platform.machine().lower()}",
            "rows": args.rows,
            "runs_per_query": args.runs,
            "storage": {
                "uncompressed_bytes": uncompressed_storage,
                "avg_row_bytes": avg_row_storage,
                "duckdb_file_bytes": disk_storage,
            },
            "queries": query_results,
            "summary": summary,
        }

        out_path = repo_root / args.out
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n")
        print(f"\nWrote benchmark report to {out_path}")
        print(f"Filter speedup (OmniBuf numeric vs JSON):      {speedup_filter}x")
        print(f"Group-by speedup (OmniBuf numeric vs JSON):    {speedup_group}x")
        if protoduck_available:
            print(f"Filter speedup (OmniBuf numeric vs protoduck): {speedup_filter_pb}x")
            print(f"Group-by speedup (OmniBuf numeric vs protoduck): {speedup_group_pb}x")
        print(
            f"Uncompressed: OmniBuf shared={raw_shared_bytes/1e6:.1f} MB "
            f"({raw_shared_bytes/args.rows:.0f} B/row), Field#0={raw_field0_bytes/1e6:.1f} MB "
            f"({raw_field0_bytes/args.rows:.0f} B/row), JSON={raw_json_bytes/1e6:.1f} MB "
            f"({raw_json_bytes/args.rows:.0f} B/row)"
        )
        print(
            f"DuckDB file:  OmniBuf shared={disk_shared_bytes/1e6:.1f} MB, "
            f"Field#0={disk_field0_bytes/1e6:.1f} MB, "
            f"Split={disk_split_bytes/1e6:.1f} MB, JSON={disk_json_bytes/1e6:.1f} MB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
