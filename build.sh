#!/bin/sh
# Build proc_hide.kpm. Needs an Android NDK (clang + ld.lld, r25 or newer).
#   NDK=/path/to/android-ndk sh build.sh [module]
set -e

D=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=${1:-proc_hide}

if [ -z "$NDK" ]; then
  for c in "$ANDROID_NDK_HOME" "$ANDROID_NDK_ROOT" "$HOME/android-ndk-r31-beta1" "$D/android-ndk"; do
    if [ -n "$c" ] && [ -d "$c" ]; then NDK=$c; break; fi
  done
fi
if [ -z "$NDK" ]; then
  echo "NDK is not set (export NDK=/path/to/android-ndk)" >&2
  exit 1
fi

T=
for d in "$NDK"/toolchains/llvm/prebuilt/*/bin; do T=$d; break; done
if [ -z "$T" ] || [ ! -x "$T/clang" ]; then
  echo "clang not found under $NDK/toolchains/llvm/prebuilt" >&2
  exit 1
fi

KP=$D/kp_headers
mkdir -p "$D/out"
"$T/clang" --target=aarch64-linux-android -nostdinc -std=gnu11 \
     -fno-pic -fno-PIC -fno-pie -fno-stack-protector -g0 \
     -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions \
     -I"$KP/." -I"$KP/include" -I"$KP/patch/include" \
     -I"$KP/linux/include" -I"$KP/linux/arch/arm64/include" \
     -I"$KP/linux/tools/arch/arm64/include" \
     -mno-outline-atomics -ffreestanding \
     -Wno-int-conversion -Wno-incompatible-pointer-types -Wno-incompatible-function-pointer-types \
     -T "$D/sdemap.lds" -c -O2 -o "$D/out/$SRC.o" "$D/$SRC.c"
"$T/ld.lld" -r -o "$D/out/$SRC.kpm" "$D/out/$SRC.o"
ls -l "$D/out/$SRC.kpm"
