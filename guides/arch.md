# Arch Linux installation

For the quickest start, [download and verify the prebuilt pacman package](../README.md#choose-an-installation). It installs the agent and console together on x86_64 Arch Linux. No AUR helper or third-party repository is needed.

## Build from source

On a current Arch installation, install the build tools and clone the standalone repository. Use a regular user account with [rustup](https://rustup.rs/) available.

```sh
sudo pacman -S --needed base-devel git clang libarchive zstd
git clone https://github.com/darkaegis-security/darkaegis.git
cd darkaegis
rustup toolchain install 1.95.0
rustup override set 1.95.0
rustup toolchain install nightly-2025-11-06 --component rust-src
```

Use the verified [bpf-linker download procedure](fedora-rhel.md#2-build-the-rpm) with the last command changed to `./scripts/build-arch.sh`. If you already have bpf-linker 0.11.1 in your PATH, simply run `./scripts/build-arch.sh`. The builder compiles the endpoint and collectors, stages the files and runs makepkg as your regular user. The PKGBUILD expects this staged directory. Local makepkg builds include build environment metadata. Review it before sharing a package.

## Install and upgrade

Review the package contents, then install the exact file printed by the builder.

```sh
pacman -Qlp ./target/packages/darkaegis-agent-0.0.1eval3rc5-1-x86_64.pkg.tar.zst
sudo pacman -U ./target/packages/darkaegis-agent-0.0.1eval3rc5-1-x86_64.pkg.tar.zst
```

[Validate the configuration and start the agent](../README.md#2-start-the-agent-and-open-the-console). An upgrade can restart a running agent. Review any `/etc/darkaegis/darkaegis.toml.pacnew` before merging changes. Recheck `sudo dactl status` and `sudo dactl coverage` after upgrading.

## Removal

Review quarantined files and preserve any evidence you need first.

```sh
sudo systemctl disable --now darkaegis-agent
sudo pacman -R darkaegis-agent
```

Local state under `/var/lib/darkaegis` remains on disk.
