#!/bin/sh
# p5 builds on a pinned stable rustc. Fail if the pin is missing or if
# anything in-tree turns on curve25519-dalek's AVX-512 backend
# (RUSTSEC-2026-0620): that backend is nightly-only in 4.x.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

pin_file=rust-toolchain.toml
if [ ! -f "$pin_file" ]; then
    echo "check-stable-toolchain: missing $pin_file" >&2
    exit 1
fi

pin=$(awk -F '"' '/^channel *=/ { print $2; exit }' "$pin_file")
if ! printf '%s' "$pin" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo "check-stable-toolchain: channel must be a pinned x.y.z release, got ${pin:-empty}" >&2
    exit 1
fi

fail=0
hit() {
    echo "check-stable-toolchain: $1" >&2
    fail=1
}

# Patterns split so this file does not match itself.
cfg_flag='--cfg'
cfg_nightly='nightly'
dalek_backend='curve25519_dalek_backend'

search() {
    _pat=$1
    _fixed=$2
    shift 2
    if [ "$_fixed" = 1 ]; then
        grep -R -n -F -- "$_pat" "$@" 2>/dev/null || true
    else
        grep -R -n -E -- "$_pat" "$@" 2>/dev/null || true
    fi
}

paths=".github install crates Cargo.toml rust-toolchain.toml"
[ -d .cargo ] && paths="$paths .cargo"

# --cfg nightly, --cfg=nightly, and the TOML array form "--cfg", "nightly".
hits=$(search "${cfg_flag}[\"']?[[:space:]]*[,=]?[[:space:]]*[\"']?${cfg_nightly}" 0 $paths)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    hit "tree sets ${cfg_flag} ${cfg_nightly}"
fi
hits=$(search "$dalek_backend" 1 $paths)
if [ -n "$hits" ]; then
    printf '%s\n' "$hits" >&2
    hit "tree sets $dalek_backend"
fi

if [ -d .github/workflows ]; then
    hits=$(search 'rust-toolchain@(nightly|beta)([^A-Za-z]|$)' 0 .github/workflows)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        hit "workflow installs a nightly or beta toolchain"
    fi
    hits=$(search 'toolchain:[[:space:]]*(nightly|beta|stable)[[:space:]]*$' 0 .github/workflows)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" >&2
        hit "workflow toolchain is not a pinned x.y.z"
    fi
    for f in .github/workflows/*.yml .github/workflows/*.yaml; do
        [ -f "$f" ] || continue
        if grep -q 'dtolnay/rust-toolchain@stable' "$f"; then
            if ! grep -Eq "toolchain:[[:space:]]*\"?${pin}\"?" "$f"; then
                hit "$f uses rust-toolchain@stable without toolchain: $pin"
            fi
        fi
    done
fi

for v in RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS; do
    eval "val=\${$v:-}"
    case "$val" in
        *"$dalek_backend"*) hit "$v sets $dalek_backend" ;;
    esac
    if printf '%s' "$val" | tr '\037' ' ' | grep -Eq -- "${cfg_flag}[[:space:]=]*${cfg_nightly}"; then
        hit "$v sets ${cfg_flag} ${cfg_nightly}"
    fi
done

if [ "${CI:-}" = true ] && command -v rustc >/dev/null 2>&1; then
    rel=$(rustc -vV | awk '/^release:/{print $2; exit}')
    case "$rel" in
        "$pin"|"$pin"-*) ;;
        *)
            echo "check-stable-toolchain: rustc release is ${rel:-unknown}, pin is $pin" >&2
            fail=1
            ;;
    esac
    if rustc -vV | grep -q nightly; then
        echo "check-stable-toolchain: rustc reports nightly" >&2
        fail=1
    fi
fi

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "check-stable-toolchain: pinned stable $pin"
