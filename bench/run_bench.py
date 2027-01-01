#!/usr/bin/env python3
"""1,000,000-row analytical & storage benchmark: omnibuf-duckdb vs DuckDB JSON."""

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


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
    duckdb_bin: str, db_path: Path, ext_path: Path, query: str, cwd: Path, runs: int
) -> tuple[float, list[float], str]:
    script_lines = [
        f"LOAD '{ext_path}';",
        f"{query};",  # warmup
        ".timer on",
    ]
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

    first_result = res.stdout.splitlines()[0] if res.stdout.splitlines() else ""
    return round(statistics.median(times_ms), 3), times_ms, first_result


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
    print(f"DuckDB: {duckdb_ver}")
    print(f"Rows:   {args.rows:,} | Runs per query: {args.runs}")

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
        db_json = tmp / "storage_json.db"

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

CREATE TABLE events_json AS
SELECT
    i AS id,
    replace(v.json_text, '9876543210', (9876543210 + i)::VARCHAR) AS payload
FROM range({args.rows}) t(i)
JOIN city_variants v ON v.idx = (i % 8);

CHECKPOINT;
"""
        print("Materializing 1,000,000 unique-row benchmark tables...")
        t0 = time.perf_counter()
        out = run_duckdb(duckdb_bin, db_bench, setup_sql, repo_root)
        if out != "8":
            raise RuntimeError(f"Expected 8 verified city variants, got: {out!r}")
        print(f"Materialized in {time.perf_counter() - t0:.2f}s")

        # Measure raw uncompressed payload bytes across 1M rows
        sizes_csv = run_duckdb(
            duckdb_bin,
            db_bench,
            """
SELECT
    (SELECT sum(octet_length(payload))::BIGINT FROM events_obuf_shared),
    (SELECT sum(octet_length(payload))::BIGINT FROM events_obuf_field0),
    (SELECT sum(strlen(payload))::BIGINT FROM events_json);
""",
            repo_root,
        )
        raw_shared_bytes, raw_field0_bytes, raw_json_bytes = [int(x) for x in sizes_csv.split(",")]

        # Measure on-disk DuckDB file sizes for isolated single-table DBs
        for src_tbl, dst_db in (
            ("events_obuf_shared", db_obuf_shared),
            ("events_obuf_field0", db_obuf_field0),
            ("events_json", db_json),
        ):
            run_duckdb(
                duckdb_bin,
                dst_db,
                f"ATTACH '{db_bench}' AS src (READ_ONLY); CREATE TABLE t AS SELECT payload FROM src.{src_tbl}; DETACH src; CHECKPOINT;",
                repo_root,
            )

        disk_shared_bytes = db_obuf_shared.stat().st_size
        disk_field0_bytes = db_obuf_field0.stat().st_size
        disk_json_bytes = db_json.stat().st_size

        # Run analytical queries (1M rows each)
        queries = {
            "filter_count_omnibuf_numeric": (
                "SELECT count(*) FROM events_obuf_shared WHERE omnibuf_get_text(payload, '9.3') = 'Frankfurt'"
            ),
            "filter_count_omnibuf_field0_numeric": (
                "SELECT count(*) FROM events_obuf_field0 WHERE omnibuf_get_text(payload, '9.3') = 'Frankfurt'"
            ),
            "filter_count_omnibuf_field0_named": (
                "SELECT count(*) FROM events_obuf_field0 WHERE omnibuf_get_text(payload, 'location.city') = 'Frankfurt'"
            ),
            "filter_count_json_extract_string": (
                "SELECT count(*) FROM events_json WHERE json_extract_string(payload, '$.location.city') = 'Frankfurt'"
            ),
            "group_by_omnibuf_numeric": (
                "SELECT omnibuf_get_text(payload, '9.3') AS city, count(*) AS cnt FROM events_obuf_shared GROUP BY 1 ORDER BY 1"
            ),
            "group_by_omnibuf_field0_numeric": (
                "SELECT omnibuf_get_text(payload, '9.3') AS city, count(*) AS cnt FROM events_obuf_field0 GROUP BY 1 ORDER BY 1"
            ),
            "group_by_omnibuf_field0_named": (
                "SELECT omnibuf_get_text(payload, 'location.city') AS city, count(*) AS cnt FROM events_obuf_field0 GROUP BY 1 ORDER BY 1"
            ),
            "group_by_json_extract_string": (
                "SELECT json_extract_string(payload, '$.location.city') AS city, count(*) AS cnt FROM events_json GROUP BY 1 ORDER BY 1"
            ),
        }

        query_results = {}
        for name, q in queries.items():
            med_ms, all_ms, sample_out = time_query_ms(
                duckdb_bin, db_bench, ext_path, q, repo_root, args.runs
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

        # Verify expected row count (125,000 for Frankfurt out of 1,000,000)
        expected_cnt = str(args.rows // len(cities))
        for k in (
            "filter_count_omnibuf_numeric",
            "filter_count_omnibuf_field0_numeric",
            "filter_count_omnibuf_field0_named",
            "filter_count_json_extract_string",
        ):
            if query_results[k]["sample_output"] != expected_cnt:
                raise RuntimeError(
                    f"Result mismatch for {k}: got {query_results[k]['sample_output']}, expected {expected_cnt}"
                )

        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "duckdb_version": duckdb_ver,
            "platform": f"{platform.system().lower()}_{platform.machine().lower()}",
            "rows": args.rows,
            "runs_per_query": args.runs,
            "storage": {
                "uncompressed_bytes": {
                    "omnibuf_shared": raw_shared_bytes,
                    "omnibuf_field0": raw_field0_bytes,
                    "json": raw_json_bytes,
                    "omnibuf_shared_vs_json_ratio": round(raw_shared_bytes / raw_json_bytes, 3),
                    "omnibuf_field0_vs_json_ratio": round(raw_field0_bytes / raw_json_bytes, 3),
                },
                "avg_row_bytes": {
                    "omnibuf_shared": round(raw_shared_bytes / args.rows, 1),
                    "omnibuf_field0": round(raw_field0_bytes / args.rows, 1),
                    "json": round(raw_json_bytes / args.rows, 1),
                },
                "duckdb_file_bytes": {
                    "omnibuf_shared": disk_shared_bytes,
                    "omnibuf_field0": disk_field0_bytes,
                    "json": disk_json_bytes,
                    "omnibuf_shared_vs_json_ratio": round(disk_shared_bytes / disk_json_bytes, 3),
                    "omnibuf_field0_vs_json_ratio": round(disk_field0_bytes / disk_json_bytes, 3),
                },
            },
            "queries": query_results,
            "summary": {
                "filter_speedup_omnibuf_numeric_vs_json": speedup_filter,
                "group_by_speedup_omnibuf_numeric_vs_json": speedup_group,
                "uncompressed_size_reduction_pct": round(
                    (1.0 - raw_shared_bytes / raw_json_bytes) * 100.0, 1
                ),
                "duckdb_file_size_reduction_pct": round(
                    (1.0 - disk_shared_bytes / disk_json_bytes) * 100.0, 1
                ),
            },
        }

        out_path = repo_root / args.out
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n")
        print(f"\nWrote benchmark report to {out_path}")
        print(f"Filter speedup (OmniBuf numeric vs JSON):   {speedup_filter}x")
        print(f"Group-by speedup (OmniBuf numeric vs JSON): {speedup_group}x")
        print(
            f"Uncompressed: OmniBuf shared={raw_shared_bytes/1e6:.1f} MB "
            f"({raw_shared_bytes/args.rows:.0f} B/row), Field#0={raw_field0_bytes/1e6:.1f} MB "
            f"({raw_field0_bytes/args.rows:.0f} B/row), JSON={raw_json_bytes/1e6:.1f} MB "
            f"({raw_json_bytes/args.rows:.0f} B/row)"
        )
        print(
            f"DuckDB file:  OmniBuf shared={disk_shared_bytes/1e6:.1f} MB, "
            f"Field#0={disk_field0_bytes/1e6:.1f} MB, JSON={disk_json_bytes/1e6:.1f} MB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
