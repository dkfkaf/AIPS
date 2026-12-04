#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || -z "$1" ]]; then
    echo "Usage: bash tools/install_pcapplusplus.sh INSTALL_PREFIX" >&2
    exit 2
fi

prefix="$(realpath -m -- "$1")"
work_dir="$(mktemp -d /tmp/miniips-pcapplusplus.XXXXXXXX)"
trap 'rm -rf -- "$work_dir"' EXIT

expected_commit=0dbbb9c75eb232135f13fdb794318c4da3270ebc
git clone --depth 1 --branch v26.07 https://github.com/seladb/PcapPlusPlus.git "$work_dir/source"
if [[ "$(git -C "$work_dir/source" rev-parse HEAD)" != "$expected_commit" ]]; then
    echo "PcapPlusPlus v26.07 resolved to an unexpected commit" >&2
    exit 1
fi

cmake -S "$work_dir/source" -B "$work_dir/build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DPCAPPP_BUILD_PCAPPP=ON \
    -DPCAPPP_BUILD_EXAMPLES=OFF \
    -DPCAPPP_BUILD_TESTS=OFF \
    -DPCAPPP_USE_PCAP=ON \
    -DPCAPPP_INSTALL=ON
CMAKE_BUILD_PARALLEL_LEVEL="${CMAKE_BUILD_PARALLEL_LEVEL:-2}" cmake --build "$work_dir/build"
cmake --install "$work_dir/build" --prefix "$prefix"
