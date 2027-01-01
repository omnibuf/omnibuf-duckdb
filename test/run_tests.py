#!/usr/bin/env python3
"""Integration test runner for omnibuf-duckdb against a real duckdb CLI binary."""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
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


def run_duckdb(duckdb_bin: str, sql: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [duckdb_bin, "-unsigned", "-csv", "-c", sql],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run omnibuf-duckdb SQL integration tests")
    parser.add_argument(
        "--extension",
        default="build/omnibuf.duckdb_extension",
        help="Path to built omnibuf.duckdb_extension",
    )
    parser.add_argument(
        "--duckdb",
        default=None,
        help="Path to duckdb CLI binary",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    ext_path = (repo_root / args.extension).resolve()
    if not ext_path.is_file():
        print(f"ERROR: extension binary not found: {ext_path}", file=sys.stderr)
        return 1

    duckdb_bin = args.duckdb or find_duckdb()
    print(f"Using DuckDB:    {duckdb_bin}")
    print(f"Using Extension: {ext_path}")

    with tempfile.TemporaryDirectory(prefix="omnibuf_duckdb_test_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        # Generate a 2,500-record 4-byte LE length-delimited framed .obuf file
        golden_bytes = (repo_root / "testdata" / "peer_update.field0.obuf").read_bytes()
        frame = struct.pack("<I", len(golden_bytes)) + golden_bytes
        (tmp_path / "stream.obuf").write_bytes(frame * 2500)

        # Generate a truncated framed file for negative error test
        (tmp_path / "truncated.obuf").write_bytes(struct.pack("<I", 100) + b"\x01\x02\x03")

        # 1. Run primary SQL integration suite
        sql_template = (repo_root / "test" / "sql" / "omnibuf.sql").read_text()
        sql = (
            sql_template.replace("__EXT_PATH__", str(ext_path))
            .replace("__TMP_DIR__", str(tmp_path))
        )
        res = run_duckdb(duckdb_bin, sql, repo_root)
        if res.returncode != 0 or "ALL_SQL_ASSERTIONS_PASSED" not in res.stdout:
            print("PRIMARY SQL TEST SUITE FAILED!", file=sys.stderr)
            print("--- STDOUT ---", file=sys.stderr)
            print(res.stdout, file=sys.stderr)
            print("--- STDERR ---", file=sys.stderr)
            print(res.stderr, file=sys.stderr)
            return 1
        print("[PASS] Primary SQL integration suite (test/sql/omnibuf.sql)")

        # 2. Negative error tests (must return non-zero exit with descriptive error)
        negative_cases = [
            (
                "omnibuf_from_json invalid JSON syntax",
                f"LOAD '{ext_path}'; SELECT omnibuf_from_json('{{invalid');",
            ),
            (
                "omnibuf_from_json non-object top-level array",
                f"LOAD '{ext_path}'; SELECT omnibuf_from_json('[1, 2, 3]');",
            ),
            (
                "omnibuf_from_json mixed-type array",
                f"LOAD '{ext_path}'; SELECT omnibuf_from_json('{{\"x\": [1, \"two\"]}}');",
            ),
            (
                "omnibuf_splice_int field_num = 0 rejected",
                f"LOAD '{ext_path}'; SELECT omnibuf_splice_int(''::BLOB, 0, 42);",
            ),
            (
                "omnibuf_splice_int field_num > MAX_FIELD_NUMBER rejected",
                f"LOAD '{ext_path}'; SELECT omnibuf_splice_int(''::BLOB, 536870912, 42);",
            ),
            (
                "omnibuf_splice_int corrupt blob rejected",
                f"LOAD '{ext_path}'; SELECT omnibuf_splice_int('\\x08'::BLOB, 1, 42);",
            ),
            (
                "read_omnibuf missing explicit file rejected",
                f"LOAD '{ext_path}'; SELECT * FROM read_omnibuf('testdata/does_not_exist.obuf');",
            ),
            (
                "read_omnibuf truncated framed file rejected",
                f"LOAD '{ext_path}'; SELECT * FROM read_omnibuf('{tmp_path}/truncated.obuf', framed := true);",
            ),
        ]

        for label, neg_sql in negative_cases:
            neg_res = run_duckdb(duckdb_bin, neg_sql, repo_root)
            if neg_res.returncode == 0:
                print(f"[FAIL] Expected error for: {label}", file=sys.stderr)
                return 1
            print(f"[PASS] Negative error check: {label}")

    print(f"All integration tests passed (1 primary suite + {len(negative_cases)} negative checks).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
