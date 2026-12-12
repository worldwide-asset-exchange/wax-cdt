#!/bin/sh
# Build the control first, then rebuild both CDT libraries with this checkout's eosiolib.
set -eu
tests=/repo/tests/pq_types
src=/repo/libraries/eosiolib
inc=/usr/local/cdt/include/eosiolib
lib=/usr/local/cdt/lib
cd /tmp
cdt-cpp -o previous.wasm "$tests/contract.cpp"

cp -R "$src/capi" "$src/contracts" "$src/core" "$inc/"
mkdir wasm native
for unit in eosiolib crypto base64 malloc; do
    cp "$src/$unit.cpp" "$inc/"
    cdt-cpp -fnative -O3 -c "$inc/$unit.cpp" -o "native/$unit.o"
done
for unit in eosiolib crypto base64; do
    cdt-cpp -O3 -c "$inc/$unit.cpp" -o "wasm/$unit.o"
done
rm "$lib/libeosio.a" "$lib/libnative_eosio.a"
cdt-ar rcs "$lib/libeosio.a" wasm/*.o
cdt-ar rcs "$lib/libnative_eosio.a" native/*.o
cdt-cpp -o candidate.wasm "$tests/contract.cpp"
cdt-cpp -fnative -o native-tests "$tests/native.cpp"
