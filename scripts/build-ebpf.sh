#!/usr/bin/env bash
# Build the kernel-side collector separately from the normal host workspace.
set -euo pipefail

repository_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ebpf_toolchain="nightly-2025-11-06"

case "$(rustc --print cfg | sed -n 's/^target_endian="\([^"]*\)"$/\1/p')" in
    little)
        bpf_target="bpfel-unknown-none"
        ;;
    big)
        bpf_target="bpfeb-unknown-none"
        ;;
    *)
        echo "unable to determine target endianness" >&2
        exit 1
        ;;
esac

required_bpf_linker_version="0.11.1"
bpf_linker=""
if [[ -n "${BPF_LINKER:-}" ]]; then
    linker_candidates=("${BPF_LINKER}")
else
    linker_candidates=(
        "$(command -v bpf-linker || true)"
        "${CARGO_HOME:-${HOME}/.cargo}/bin/bpf-linker"
    )
fi
for candidate in "${linker_candidates[@]}"; do
    if [[ -x "${candidate}" ]] &&
        [[ "$("${candidate}" --version 2>/dev/null)" == "bpf-linker ${required_bpf_linker_version}" ]]; then
        bpf_linker="${candidate}"
        break
    fi
done

if [[ -z "${bpf_linker}" ]]; then
    echo "bpf-linker ${required_bpf_linker_version} is required; set BPF_LINKER to the matching executable" >&2
    exit 1
fi

exec cargo +"${ebpf_toolchain}" build \
    --manifest-path "${repository_root}/ebpf/Cargo.toml" \
    --locked --package darkaegis-ebpf \
    --release \
    --target "${bpf_target}" \
    --target-dir "${repository_root}/target/ebpf" \
    --config "target.${bpf_target}.linker=\"${bpf_linker}\"" \
    --config "target.${bpf_target}.rustflags=[\"-C\",\"link-arg=--btf\",\"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo\",\"--remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup\",\"--remap-path-prefix=${repository_root}=.\"]" \
    -Z build-std=core
