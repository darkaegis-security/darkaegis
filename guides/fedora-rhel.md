# Build and install on Fedora or Red Hat Enterprise Linux

Fedora users can [download and install the prebuilt RC5 RPM](../README.md#choose-an-installation). For RHEL or a local build, follow the steps below.

Use this evaluation procedure on an **x86_64 Linux host with systemd**.
Build on the target distribution and release so the binaries match its
system libraries. One locally built RPM installs both `darkaegis-agent`
and `dactl`, their service unit, collectors, examples and offline guides.
There is no DarkAegis DNF repository to enable. Native Fedora and RHEL
installation and kernel coverage still need qualification.

## 1. Prepare the build host

Use a regular user account for the build. On RHEL, ensure the standard
BaseOS and AppStream repositories are available. See Red Hat's
[development tools guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/developing_c_and_cpp_applications_in_rhel_10/preparing-a-development-workstation)
and Fedora's [RPM build tools](https://packages.fedoraproject.org/pkgs/rpm/rpm-build/).

```sh
sudo dnf install git gcc make clang binutils pkgconf-pkg-config rpm-build rpm cpio diffutils tar zstd /usr/bin/curl
git clone https://github.com/darkaegis-security/darkaegis.git
cd darkaegis
clang --print-targets | grep -i bpf
```

If Clang lists no BPF target, stop and install a BPF-capable Clang first.
Install [rustup](https://rustup.rs/) for your account if needed. Start a
new shell after installation, then return to the checkout.

```sh
rustup toolchain install 1.95.0
rustup override set 1.95.0
rustup toolchain install nightly-2025-11-06 --component rust-src
```

## 2. Build the RPM

These commands use the upstream
[bpf-linker 0.11.1 x86_64 Linux archive](https://github.com/aya-rs/bpf-linker/releases/tag/v0.11.1).
The archive includes the linker without requiring a matching system LLVM
development package. Check the digest before extraction. Run the entire
block from the repository root. A failed download or checksum stops the build.

```sh
(
  set -eu
  mkdir -p target/tools
  cd target/tools
  curl --fail --location --proto '=https' --proto-redir '=https' \
    -o bpf-linker.tar.zst \
    https://github.com/aya-rs/bpf-linker/releases/download/v0.11.1/bpf-linker-x86_64-unknown-linux-musl.tar.zst
  echo 'e058a6aecc9e65fa4c977b298a8e4b738424d7629769fd352eed409fb57e16e8  bpf-linker.tar.zst' | sha256sum -c -
  tar --zstd -xf bpf-linker.tar.zst bpf-linker
  export BPF_LINKER="$PWD/bpf-linker"
  cd ../..
  ./scripts/build-rpm.sh
)
```

If your organization provides the same linker, set `BPF_LINKER` to its
absolute path and run `./scripts/build-rpm.sh` directly. The first build
requires access to the Rust dependencies. The final line names the RPM.

## 3. Install and verify

From the same checkout, use the exact path printed by the builder.
The Bash commands below stop if more than one build matches. Inspect the
file list and DNF transaction before approving installation. Use [DNF to install the local package](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_software_with_the_dnf_tool/installing-rhel-content).
The local build is unsigned. Follow your organization's package signing
policy before installation.

```sh
(
  set -eu
  set -- ./target/packages/darkaegis-agent-0.0.1-0.5.eval3.rc5.1*.x86_64.rpm
  if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    echo "Expected a single RPM. Check target/packages/." >&2
    exit 1
  fi
  rpm -qpl "$1"
  sudo dnf install "$1"
  sudo dactl config check --config /etc/darkaegis/darkaegis.toml
)
```

Start the service only after the configuration passes validation.

```sh
sudo systemctl enable --now darkaegis-agent
dactl version --json
sudo dactl status
sudo dactl coverage
sudo dactl console
```

Fresh installs start with collection and enforcement off. Follow the
[diagnostic walkthrough](../README.md#inspect-a-test-alert), then
[enable process collection](../README.md#enable-local-process-collection).
Recheck `sudo dactl coverage` after restarting. Kernel support, security
policy and individual attachment results determine which collectors work.

## Troubleshooting and removal

- Inspect `sudo journalctl -u darkaegis-agent -b -n 50` and the **Health**
  view for attachment or permission failures. Keep SELinux enforcing.
  Review relevant AVC denials with your system administrator. The RPM
  includes no custom SELinux policy. [File quarantine](file-quarantine.md)
  refuses files with extended attributes, including SELinux labels.
- The Debian APT transaction helper is specific to Debian packages.
  This RPM does not monitor DNF transactions through that helper.
- For upgrades, build the newer checkout and install its exact RPM path
  with DNF. Review any `.rpmnew` file using `sudo dactl config diff`
  before merging settings. An upgrade can restart a running agent.
  Verify service and collector health again.
- Before removal, review held files and preserve any needed evidence.
  Run `sudo systemctl disable --now darkaegis-agent` followed by
  `sudo dnf remove darkaegis-agent`. Local state under
  `/var/lib/darkaegis` stays on disk.
