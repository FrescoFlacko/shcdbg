#!/usr/bin/env bash
# Build an isolated, static Linux x86-64 debugger using upstream's Docker dependencies.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="${SHCDBG_ROOT:-$HOME/.shcdbg}"
upstream=74517de90dc92855571c8fb76941b1051bc41d8e
image="${SHCDBG_BUILD_IMAGE:-shcdbg-build}"
mkdir -p "$root/bin"
if [ ! -d "$root/wibo/.git" ]; then
  git clone https://github.com/decompals/wibo "$root/wibo"
  git -C "$root/wibo" checkout -b work/shcdbg "$upstream"
  git -C "$root/wibo" apply "$here/wibo.patch"
  git -C "$root/wibo" add CMakeLists.txt src/main.cpp src/guest_debug.cpp src/guest_debug.h dll/kernel32/processthreadsapi.cpp
  git -C "$root/wibo" commit -m 'Add opt-in Linux guest breakpoint and phase capture debugger'
fi
# Never reset or overwrite an existing source branch.
git -C "$root/wibo" merge-base --is-ancestor "$upstream" HEAD
test -f "$root/wibo/src/guest_debug.cpp"
docker build --target dependencies -t "$image" "$root/wibo"
docker run --rm -v "$root/wibo:/wibo" -w /wibo "$image" sh -c '
  cmake -S /wibo -B /wibo/build --preset release64-clang \
    -DCMAKE_TOOLCHAIN_FILE=/wibo/cmake/toolchains/x86_64-alpine-linux-musl.cmake \
    -DWIBO_ENABLE_LTO=OFF -DWIBO_ENABLE_LIBURING=OFF -DWIBO_ENABLE_FIXTURE_TESTS=OFF
  cmake --build /wibo/build -j 4
'
install -m 755 "$root/wibo/build/wibo" "$root/bin/wibo-dbg"
cp "$root/wibo/LICENSE" "$root/bin/LICENSE.wibo"
sha256sum "$root/bin/wibo-dbg"
