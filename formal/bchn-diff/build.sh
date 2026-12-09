#!/usr/bin/env bash
set -euo pipefail

BCHN_SRC="${BCHN_SRC:-../bitcoin-cash-node}"
BCHN_BUILD_DIR="${BCHN_BUILD_DIR:-/tmp/bchn-diff-build}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/build"

if [ ! -f "${BCHN_BUILD_DIR}/src/libbitcoinconsensus.a" ]; then
  cmake -S "${BCHN_SRC}" -B "${BCHN_BUILD_DIR}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_BITCOIN_DAEMON=OFF \
    -DBUILD_BITCOIN_WALLET=OFF \
    -DBUILD_BITCOIN_ZMQ=OFF \
    -DBUILD_BITCOIN_CLI=OFF \
    -DBUILD_BITCOIN_TX=OFF \
    -DBUILD_BITCOIN_QT=OFF \
    -DBUILD_BITCOIN_SEEDER=OFF \
    -DBUILD_LIBBITCOINCONSENSUS=OFF \
    -DENABLE_TEST=OFF \
    -DENABLE_MAN=OFF \
    -DENABLE_QRCODE=OFF \
    -DENABLE_UPNP=OFF \
    -DENABLE_NATPMP=OFF \
    -DENABLE_DBUS_NOTIFICATIONS=OFF
  cmake --build "${BCHN_BUILD_DIR}" --target bitcoinconsensus -j "$(nproc)"
fi

mkdir -p "${OUT_DIR}"
g++ -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter \
  -DHAVE_CONFIG_H -DHAVE_BUILD_INFO \
  -DBOOST_SP_USE_STD_ATOMIC -DBOOST_AC_USE_STD_ATOMIC \
  -I"${BCHN_SRC}/src" \
  -I"${BCHN_SRC}/src/univalue/include" \
  -I"${BCHN_SRC}/src/secp256k1/include" \
  -I"${BCHN_BUILD_DIR}/src" \
  "${SCRIPT_DIR}/bchn_vm_eval.cpp" \
  -o "${OUT_DIR}/bchn_vm_eval" \
  -Wl,--start-group \
    "${BCHN_BUILD_DIR}/src/libbitcoinconsensus.a" \
    "${BCHN_BUILD_DIR}/src/libscript.a" \
    "${BCHN_BUILD_DIR}/src/libcommon.a" \
    "${BCHN_BUILD_DIR}/src/libutil.a" \
    "${BCHN_BUILD_DIR}/src/secp256k1/libsecp256k1.a" \
    "${BCHN_BUILD_DIR}/src/crypto/libcrypto.a" \
    "${BCHN_BUILD_DIR}/src/univalue/libunivalue.a" \
  -Wl,--end-group \
  -lgmpxx -lgmp -lboost_filesystem -lboost_chrono -lcrypto -lpthread

echo "Built ${OUT_DIR}/bchn_vm_eval (BCHN $(git -C "${BCHN_SRC}" rev-parse --short HEAD))"
