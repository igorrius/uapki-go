#!/usr/bin/env bash
# Builds uapki.wasm from the UAPKI submodule for a server host (wazero):
# a standalone reactor module whose HTTP (OCSP, CRL, time-stamps) is an
# import, uapki_host.http, done by the Go code in this repository.
#
# The toolchain (Emscripten via emsdk) is pinned. The UAPKI sources are
# copied to a temporary directory and patched there (uapkiwasm/patches),
# so the submodule stays clean.
#
# Usage: scripts/build-wasm.sh [output]   (default: uapki.wasm)
# Needs: bash, git, python3, cmake, make. Linux x86_64.
set -euo pipefail

EMSDK_VERSION=7.0.5

root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
out="$(realpath -m "${1:-$root/uapki.wasm}")"
tools="${UAPKI_TOOLS_DIR:-$root/.tools}"
emsdk="$tools/emsdk-$EMSDK_VERSION"

if [ ! -x "$emsdk/upstream/emscripten/emcc" ]; then
	rm -rf "$emsdk"
	mkdir -p "$tools"
	git clone --quiet --depth 1 https://github.com/emscripten-core/emsdk.git "$emsdk"
	"$emsdk/emsdk" install "$EMSDK_VERSION" >/dev/null
	"$emsdk/emsdk" activate "$EMSDK_VERSION" >/dev/null
fi
# shellcheck disable=SC1091
EMSDK_QUIET=1 source "$emsdk/emsdk_env.sh"

src="$root/uapkiwasm/UAPKI"
[ -f "$src/library/CMakeLists.txt" ] || { echo "UAPKI sources missing: git submodule update --init" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp -r "$src/library" "$work/library"
for p in "$root"/uapkiwasm/patches/*.patch; do
	patch -s -d "$work" -p1 <"$p"
done

flags="-DUAPKI_HOST_HTTP -ffile-prefix-map=$work=."
emcmake cmake -S "$work/library" -B "$work/build" \
	-DCMAKE_BUILD_TYPE=MinSizeRel \
	-DUAPKI_LIBS_TYPE=STATIC \
	-DUAPKI_CM_PKCS12_LIB_TYPE=STATIC \
	-DUAPKI_DISABLE_COPY=ON \
	-DCMAKE_C_FLAGS="$flags" \
	-DCMAKE_CXX_FLAGS="$flags" >/dev/null
cmake --build "$work/build" -j"$(nproc)" --target uapki cm-pkcs12 >/dev/null

b="$work/build"
em++ -O2 -x c "$root/uapkiwasm/stub.c" -x none \
	"$b/uapki/libuapki.a" "$b/cm-pkcs12/libcm-pkcs12.a" "$b/uapkif/libuapkif.a" "$b/uapkic/libuapkic.a" \
	-o "$out" \
	-sSTANDALONE_WASM=1 --no-entry \
	-sEXPORTED_FUNCTIONS=_process,_json_free,_malloc,_free \
	-sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=33554432 -sSTACK_SIZE=4194304 \
	-sERROR_ON_UNDEFINED_SYMBOLS=0 2>/dev/null

echo "built $out (UAPKI $(git -C "$src" rev-parse --short HEAD), Emscripten $EMSDK_VERSION) sha256 $(sha256sum "$out" | cut -d' ' -f1)"
