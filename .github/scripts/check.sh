#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later

set -euo pipefail

[[ $# -ge 1 ]]
source_dir=$(cd -- "$(dirname -- "$0")/../.." && pwd)
check_dir=$(realpath -m -- "$1")
shift
[[ ! -e $check_dir/build && ! -e $check_dir/stage ]]
mkdir -p -- "$check_dir/runtime" "$check_dir/units"
chmod 0700 "$check_dir/runtime"

run() {
        env -i PATH=/usr/bin:/bin LC_ALL=C \
                CC="${CC:-cc}" \
                PKG_CONFIG_PATH="${PKG_CONFIG_PATH:-}" \
                ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
                UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
                "$@"
}

cd -- "$source_dir"
git -c safe.directory="$source_dir" diff --check
shellcheck .github/scripts/check.sh
actionlint .github/workflows/ci.yml
xmllint --nonet --noout --valid man/*.xml
xmllint --nonet --noout polkit/*.policy
python3 -I .github/scripts/check-docs.py

run meson setup "$check_dir/build" "$source_dir" --prefix=/usr -Dwerror=true "$@"
run meson compile -C "$check_dir/build"
run meson test -C "$check_dir/build" --print-errorlogs
run meson install -C "$check_dir/build" --no-rebuild --destdir="$check_dir/stage"
test -x "$check_dir/stage/usr/libexec/platformd-secretd"
test -f "$check_dir/stage/usr/share/varlink/io.platformd.Secret.varlink"
icon=$(xmllint --xpath 'string(/policyconfig/icon_name)' "$check_dir/stage/usr/share/polkit-1/actions/io.platformd.secret1.policy")
test -s "$check_dir/stage/usr/share/icons/hicolor/512x512/apps/$icon.png"
test -f "$check_dir/stage/usr/share/man/man8/platformd-secretd.service.8"
(
        cd -- "$check_dir/build/man"
        for file in *.[18]; do
                groff -man -Tutf8 "$file" >/dev/null 2>"$check_dir/man-errors"
                if [[ -s $check_dir/man-errors ]]; then
                        cat "$check_dir/man-errors" >&2
                        exit 1
                fi
        done
)

unit=platformd-secretd.service
unit_file="$check_dir/stage/usr/lib/systemd/user/$unit"
test -f "$unit_file"
[[ $(grep '^ExecStart=' "$unit_file") == 'ExecStart=/usr/libexec/platformd-secretd' ]]
sed "s|^ExecStart=/usr/libexec/platformd-secretd$|ExecStart=$check_dir/stage/usr/libexec/platformd-secretd|" \
        "$unit_file" > "$check_dir/units/$unit"
env -i PATH=/usr/bin:/bin XDG_RUNTIME_DIR="$check_dir/runtime" \
        SYSTEMD_UNIT_PATH="$check_dir/units:/usr/lib/systemd/user" \
        systemd-analyze --user --man=no --generators=no verify "$check_dir/units/$unit"
