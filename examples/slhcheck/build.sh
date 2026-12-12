#!/usr/bin/env bash
# Builds the slhcheck contract with the WAX CDT: slhcheck.wasm and slhcheck.abi in build/, or in
# the directory given as the first argument.
# Run in a Linux environment with cdt-cpp on PATH, or set CDT_CPP.

set -Eeuo pipefail

contract="slhcheck"
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source_file="${repo_root}/src/${contract}.cpp"
include_dir="${repo_root}/include"
output_dir="${1:-${repo_root}/build}"
compiler="${CDT_CPP:-cdt-cpp}"

if ! command -v "${compiler}" >/dev/null 2>&1; then
    echo "WAX CDT compiler '${compiler}' was not found." >&2
    echo "Install WAX CDT or set CDT_CPP to the compiler path." >&2
    exit 127
fi

if [[ ! -f "${source_file}" || ! -d "${include_dir}" ]]; then
    echo "Missing ${source_file} or ${include_dir}." >&2
    exit 2
fi

mkdir -p "${output_dir}"

# The compiler writes into an empty directory, so a file found there afterwards comes from this
# build. The pair replaces the previous one only when both files exist.
staging="$(mktemp -d "${output_dir}/.staging.XXXXXX")"
trap 'rm -rf -- "${staging}"' EXIT

echo "Building ${contract} with $("${compiler}" --version)..."
"${compiler}" \
    -abigen \
    -contract "${contract}" \
    -I "${include_dir}" \
    -o "${staging}/${contract}.wasm" \
    "${source_file}"

for extension in wasm abi; do
    if [[ ! -s "${staging}/${contract}.${extension}" ]]; then
        echo "The build did not create ${contract}.${extension}." >&2
        exit 1
    fi
done

mv -f -- "${staging}/${contract}.wasm" "${staging}/${contract}.abi" "${output_dir}/"

echo "Created:"
echo "  ${output_dir}/${contract}.wasm"
echo "  ${output_dir}/${contract}.abi"
