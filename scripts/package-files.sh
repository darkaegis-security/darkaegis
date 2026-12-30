# Sourced by all native package builders from the repository root.
# The caller uses strict mode and takes care of distribution-specific files.
if [[ $(uname -m) != x86_64 ]]; then
    echo "The package requires a native x86_64 build." >&2
    exit 1
fi
for tool in cargo clang; do
    command -v "$tool" >/dev/null || { echo "Required build tool missing: $tool" >&2; exit 1; }
done

# Map dependency and toolchain paths as well as this checkout. Rust embeds
# source locations in panic messages even when debug information is disabled.
cargo build --locked --release --target-dir target/native -p darkaegis-agent -p dactl \
    --config "build.rustflags=[\"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo\",\"--remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup\",\"--remap-path-prefix=$root=.\"]"
scripts/build-ebpf.sh

# Package permissions must be independent of the build user's umask. The
# agent verifies that its privileged collector objects cannot be group-written.
umask 022
mkdir -p target/packages
stage=$(mktemp -d "$root/target/packages/build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
tree="$stage/root"
objects="$tree/usr/lib/darkaegis/ebpf"
docs="$tree/usr/share/doc/darkaegis-agent"
install -d "$tree/usr/bin" "$objects" "$docs"
for tool in darkaegis-agent dactl; do
    install -m 0755 "target/native/release/$tool" "$tree/usr/bin/$tool"
done
install -m 0644 target/ebpf/bpfel-unknown-none/release/darkaegis-ebpf "$objects/"

build_object() {
    local input=$1 output=$2
    shift 2
    clang -target bpf -O2 -g -Wall -Werror -fdebug-compilation-dir=. \
        "-fdebug-prefix-map=$root=." "$@" -c "$input" -o "$objects/$output"
}
build_object ebpf/exec-source/current_exec.bpf.c darkaegis-current-exec.bpf.o
build_object ebpf/exec-source/graph_exec.bpf.c darkaegis-graph-exec.bpf.o
build_object ebpf/exec-source/exec_arguments.bpf.c darkaegis-exec-arguments.bpf.o -D__TARGET_ARCH_x86 -DDA_ARGUMENT_GRAPH=1
build_object ebpf/identity-source/task_birth_source.bpf.c darkaegis-task-birth.bpf.o
build_object ebpf/file-actor/file_actor.bpf.c darkaegis-file-actor.bpf.o
build_object ebpf/exec-source/interpreter_evidence.bpf.c darkaegis-interpreter-evidence.bpf.o
build_object ebpf/exec-source/file_write_guard.bpf.c darkaegis-file-write.bpf.o
build_object ebpf/exec-source/persistence_mutation.bpf.c darkaegis-persistence-mutation.bpf.o
install -Dm 0644 packaging/darkaegis.toml "$tree/etc/darkaegis/darkaegis.toml"
install -Dm 0644 packaging/systemd/darkaegis-agent.service "$tree/usr/lib/systemd/system/darkaegis-agent.service"
install -m 0644 README.md LICENSE.md PERSONAL-USE-GRANT.md "$docs/"
install -d "$docs/guides" "$docs/examples" "$docs/ebpf-source"
install -m 0644 guides/darkaegis-agent.md guides/dactl.md guides/local-follow-up.md guides/digest-hunting.md \
    guides/file-quarantine.md guides/authentication.md guides/portable-evidence.md guides/fedora-rhel.md guides/arch.md "$docs/guides/"
# Only distribute the shipped examples and collector sources. Local configs,
# editor backups and files added to these directories stay out of the package.
install -m 0644 packaging/examples/{local-alert-store,local-metadata,process-only}.toml "$docs/examples/"
for source in \
    exec-source/{current_exec,exec_arguments,file_write_guard,graph_exec}.bpf.c \
    exec-source/{interpreter_evidence,interpreter_input,persistence_mutation}.bpf.c \
    exec-source/{pre_exec_image,pre_exec_target,script_launch}.bpf.c \
    file-actor/{COPYING,file_actor.bpf.c} \
    identity-source/{COPYING,task_birth_source.bpf.c}; do
    install -Dm 0644 "ebpf/$source" "$docs/ebpf-source/$source"
done
install -Dm 0644 vendor/libsqlite3-sys-*/LICENSE "$docs/licenses/libsqlite3-sys"
