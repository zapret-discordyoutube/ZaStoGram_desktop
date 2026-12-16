# This file is part of Telegram Desktop,
# the official desktop application for the Telegram messaging service.
#
# For license and copyright information please follow this link:
# https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL

# Run as a script after cargo builds td_e2e_openmls_bridge on Windows:
#   cmake -D library=<.lib> -D rustc=<rustc> -P drop_rust_compiler_builtins.cmake
#
# Telegram links two Rust static libraries, tdesktop_rust (every upstream crate,
# see prepare.py) and the openmls bridge, and each carries compiler_builtins.
# The intrinsics there (__udivti3 and friends) are weak externals with a
# toolchain-specific default, so two copies stop MSVC with LNK1227 (found with
# the 7.5.3 merge, when tdesktop_rust started to divide 128-bit numbers).
# The intrinsics have plain C names and the same contract in every toolchain,
# so the bridge takes them from tdesktop_rust: its compiler_builtins members
# are dropped here.  Idempotent: a library without them is left untouched.

if (NOT library OR NOT rustc)
    message(FATAL_ERROR "library and rustc must be set")
endif()

execute_process(
    COMMAND ${rustc} --print sysroot
    OUTPUT_VARIABLE sysroot
    OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY)
execute_process(
    COMMAND ${rustc} -vV
    OUTPUT_VARIABLE rustc_version
    COMMAND_ERROR_IS_FATAL ANY)
string(REGEX MATCH "host: ([^\n]+)" _ "${rustc_version}")
set(llvm_ar ${sysroot}/lib/rustlib/${CMAKE_MATCH_1}/bin/llvm-ar.exe)
if (NOT EXISTS ${llvm_ar})
    message(FATAL_ERROR "llvm-ar not found at ${llvm_ar}: "
        "add the llvm-tools component to rust-toolchain.toml")
endif()

execute_process(
    COMMAND ${llvm_ar} t ${library}
    OUTPUT_VARIABLE members
    COMMAND_ERROR_IS_FATAL ANY)
string(REGEX MATCHALL "compiler_builtins-[^\n]+\\.rcgu\\.o" builtins "${members}")
list(REMOVE_DUPLICATES builtins)
if (NOT builtins)
    return()
endif()
execute_process(
    COMMAND ${llvm_ar} d ${library} ${builtins}
    COMMAND_ERROR_IS_FATAL ANY)
list(LENGTH builtins count)
message(STATUS "Dropped ${count} compiler_builtins object(s) from ${library}")
