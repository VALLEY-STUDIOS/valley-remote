#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "usage: $0 VERSION TARGET ARCHIVE_SUFFIX OUTPUT_DIR" >&2
    exit 2
fi

version=$1
target=$2
archive_suffix=$3
output_dir=$4

root_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
binary_dir="$root_dir/target/$target/release"
package_name="valley-remote-${version}-${archive_suffix}"
stage_dir="$output_dir/$package_name"

for binary in valley-server valley-client; do
    if [[ ! -x "$binary_dir/$binary" ]]; then
        echo "missing release binary: $binary_dir/$binary" >&2
        exit 1
    fi
done

rm -rf "$stage_dir"
mkdir -p "$stage_dir"

install -m 755 "$binary_dir/valley-server" "$stage_dir/valley-server"
install -m 755 "$binary_dir/valley-client" "$stage_dir/valley-client"
install -m 644 "$root_dir/README.md" "$stage_dir/README.md"
install -m 644 "$root_dir/LICENSE" "$stage_dir/LICENSE"
cp -R "$root_dir/config" "$stage_dir/config"
cp -R "$root_dir/systemd" "$stage_dir/systemd"
cp -R "$root_dir/pam" "$stage_dir/pam"
rm -f "$stage_dir/pam/pam_valley.so"
install -m 755 "$root_dir/scripts/e2e-v3.sh" "$stage_dir/e2e-v3.sh"

tar -C "$output_dir" -czf "$output_dir/$package_name.tar.gz" "$package_name"
printf '%s\n' "$output_dir/$package_name.tar.gz"
