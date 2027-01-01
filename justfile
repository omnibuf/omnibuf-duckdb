# List available recipes
default:
    @just --list

# Configure CMake Release build
configure:
    cmake -B build -DCMAKE_BUILD_TYPE=Release

# Build omnibuf.duckdb_extension (Release, C_STRUCT v1.2.0 metadata footer)
build: configure
    cmake --build build -j

# Run full SQL integration test suite against DuckDB CLI
test: build
    python3 test/run_tests.py

# Run 1,000,000-row analytical & storage benchmark and write testdata/benchmarks.json
bench: build
    python3 bench/run_bench.py

# Clean rebuild with strict warnings as errors (-Wall -Wextra -Wpedantic -Werror)
lint:
    cmake -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build --clean-first -j

# Remove build artifacts
clean:
    rm -rf build dist

# Full continuous integration gate
ci: lint test
