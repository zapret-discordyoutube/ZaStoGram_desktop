#!/usr/bin/env python3
"""The openmls bridge is built with the same Rust toolchain as tdesktop_rust.

Telegram.exe links two Rust static libraries: tdesktop_rust (every upstream
crate, built by prepare.py with rustToolchain) and our td_e2e_openmls_bridge
(cmake/lib_openmls_bridge.cmake, toolchain from its rust-toolchain.toml).
Each carries compiler_builtins; copies from two different toolchains define
the same weak intrinsics with different defaults and the MSVC linker stops
with LNK1227 (found on __udivti3 after the 7.5.3 merge). With one toolchain
the copies are identical and the linker takes either.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PREPARE = ROOT / "Telegram/build/prepare/prepare.py"
TOOLCHAIN = ROOT / "Telegram/SourceFiles/e2e_cloud/mls/openmls_bridge/rust-toolchain.toml"


def main() -> int:
    prepare = re.search(r"^rustToolchain\s*=\s*'([^']+)'", PREPARE.read_text(), re.M)
    bridge = re.search(r'^channel\s*=\s*"([^"]+)"', TOOLCHAIN.read_text(), re.M)
    if not prepare or not bridge:
        print("rustToolchain in prepare.py or channel in rust-toolchain.toml not found")
        return 1
    if prepare.group(1) != bridge.group(1):
        print(f"openmls bridge toolchain {bridge.group(1)} != prepare.py rustToolchain "
              f"{prepare.group(1)}: set channel in {TOOLCHAIN.relative_to(ROOT)}")
        return 1
    print(f"rust toolchain {prepare.group(1)} — ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
