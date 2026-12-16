#!/bin/sh
# builds the browser verifier into web/pkg
set -eu
cd "$(dirname "$0")/.."

# ring compiles C for wasm, which Apple's clang can't target
cc="${CC_wasm32_unknown_unknown:-clang}"
if ! "$cc" -print-targets 2>/dev/null | grep -q wasm32; then
    echo "$cc can't target WebAssembly. Set CC_wasm32_unknown_unknown to a clang" >&2
    echo "that can, such as the one in wasi-sdk: https://github.com/WebAssembly/wasi-sdk/releases" >&2
    exit 1
fi
export CC_wasm32_unknown_unknown="$cc"
export AR_wasm32_unknown_unknown="${AR_wasm32_unknown_unknown:-$(dirname "$cc")/llvm-ar}"

cargo build -p oathcap-web --target wasm32-unknown-unknown --release
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
    target/wasm32-unknown-unknown/release/oathcap_web.wasm
