#!/bin/bash
# Builds and runs the host test of the pure "Check connection" core (no Qt needed). Usage: run_pathtest_core_test.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$HERE/../..
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
g++ -std=c++17 -Wall -Wextra -I"$SRC" "$SRC/zsg_pathtest/pathtest_core.cpp" "$HERE/pathtest_core_test.cpp" -o "$T/test"
"$T/test" "$HERE/fixtures"
