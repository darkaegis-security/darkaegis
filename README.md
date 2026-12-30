# DarkAegis — privacy-first Linux EDR

[DarkAegis](https://darkaegis.io/edr.html) is a Linux endpoint detection and response (EDR) tool written in Rust for administrators who want to investigate suspicious activity directly on a host. Its agent uses eBPF to observe process and network activity and can monitor changes to files such as cron configuration and systemd service units. You choose which collectors to enable. Detection and investigation work offline.

`dactl` is the agent's command-line tool and terminal console. Use it to read the evidence behind a finding, trace process ancestry, or review execution prevention decisions. The Defense view distinguishes files that **would have been blocked** in audit mode from executions the agent **actually blocked** in enforce mode.

[![dactl Alerts view with a medium-severity finding selected and its file path, process ID, and detection rationale visible in the preview](guides/images/dactl-alerts.png)](guides/images/dactl-alerts.png)

*In this example, running a harmless copy of `true` from `/tmp` triggered **Execution from temporary path**. Four labeled self-tests show the other severity levels.*

**[Download and install RC5](#choose-an-installation)** · [DEB](https://github.com/darkaegis-security/darkaegis/releases/download/v0.0.1-eval3-rc5/darkaegis-agent-eval3-rc5-amd64.deb) · [RPM](https://github.com/darkaegis-security/darkaegis/releases/download/v0.0.1-eval3-rc5/darkaegis-agent-eval3-rc5-x86_64.rpm) · [Arch](https://github.com/darkaegis-security/darkaegis/releases/download/v0.0.1-eval3-rc5/darkaegis-agent-0.0.1eval3rc5-1-x86_64.pkg.tar.zst) · [Inspect a test alert](#inspect-a-test-alert) · [Enable process collection](#enable-local-process-collection) · [Usage and licensing](#usage-and-licensing)

## Operator guides

- [Administer darkaegis-agent](guides/darkaegis-agent.md) — choose what the host collects, keep evidence across restarts, and verify which protections are active.
- [Investigate with dactl](guides/dactl.md) — follow a finding from the alert queue to the process, its ancestry, related activity, and any recorded response.
- [Hunt for a file by SHA-256](guides/digest-hunting.md) — look up measured executions and blocked attempts, check coverage, and save a local watch.
- [Review SSH and sudo history](guides/authentication.md) — enable local login evidence and understand when a process can be linked to a session.
- [Preserve a finding](guides/portable-evidence.md) — preview, encrypt and verify a portable evidence package.
- [Quarantine and restore a file](guides/file-quarantine.md) — inspect a specific file, authorize a hold and verify recovery.

All three packages install the guides under `/usr/share/doc/darkaegis-agent/guides/` for offline use, including [how to bookmark a finding and resume a local investigation](guides/local-follow-up.md).

## What an investigation looks like

A legitimate installer and an unexpected shell can both run a file from `/tmp`. With temporary-path execution monitoring enabled, DarkAegis raises **Execution from temporary path** when it observes a successful execution there. In the console's **Alerts** view, select the finding. **Enter** shows the executed path and why the rule fired. **a** shows the recorded parent processes. **g** lists other findings for that same process instance, even if Linux later reuses its PID.

## Usage and licensing

- **Personal, noncommercial use is free.** You can use both tools on your own devices for personal purposes without an account, subscription, or activation. [Personal Use Grant](PERSONAL-USE-GRANT.md)
- **Organizational evaluation.** An organization may evaluate the software for less than 32 consecutive calendar days under the [evaluation license](LICENSE.md).
- **Business production use requires a paid DarkAegis endpoint license.** This applies when you use either tool to protect systems for your business, employer, or client, including on a personally owned device.
- **Web dashboard.** The free personal edition includes only `darkaegis-agent` and `dactl`. The web dashboard requires a separate paid business or enterprise subscription.

## Choose an installation

Each package installs **both `darkaegis-agent` and `dactl`** (local protocol 123), the systemd unit, collectors, examples and offline guides. Use an x86_64 Linux host with systemd and glibc 2.39 or newer. Check with `getconf GNU_LIBC_VERSION`. A fresh installation leaves the service stopped and both collection and enforcement off.

### 1. Download and verify

Save [SHA256SUMS](https://github.com/darkaegis-security/darkaegis/releases/download/v0.0.1-eval3-rc5/SHA256SUMS) and **one** package in a new directory. Open a terminal there.

| Distribution | Download | Install after verification |
| --- | --- | --- |
| Debian / Ubuntu | [Download DEB](https://github.com/darkaegis-security/darkaegis/releases/download/v0.0.1-eval3-rc5/darkaegis-agent-eval3-rc5-amd64.deb) | `sudo apt install ./darkaegis-agent-eval3-rc5-amd64.deb` |
| Fedora | [Download RPM](https://github.com/darkaegis-security/darkaegis/releases/download/v0.0.1-eval3-rc5/darkaegis-agent-eval3-rc5-x86_64.rpm) | `sudo dnf install ./darkaegis-agent-eval3-rc5-x86_64.rpm` |
| Arch Linux | [Download Arch package](https://github.com/darkaegis-security/darkaegis/releases/download/v0.0.1-eval3-rc5/darkaegis-agent-0.0.1eval3rc5-1-x86_64.pkg.tar.zst) | `sudo pacman -U ./darkaegis-agent-0.0.1eval3rc5-1-x86_64.pkg.tar.zst` |

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Continue only if the **exact filename you downloaded** shows `OK`. Run the install command from its row above. These evaluation packages are unsigned. The checksums verify file integrity. Follow your organization's signing policy.

### 2. Start the agent and open the console

```sh
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
```

After the check succeeds, run the following commands.

```sh
sudo systemctl enable --now darkaegis-agent
sudo dactl status
sudo dactl coverage
sudo dactl console
```

Next, [inspect a test alert](#inspect-a-test-alert), then [enable process collection](#enable-local-process-collection). If you already run a standalone build, save a copy of `/etc/darkaegis/darkaegis.toml` first. Upgrading can restart a running service. Review any package manager configuration prompts, `.pacnew` or `.rpmnew` files before merging changes.

See [RC5 release notes](https://github.com/darkaegis-security/darkaegis/releases/tag/v0.0.1-eval3-rc5) for test coverage and limitations. To build from source, follow the [Debian / Ubuntu](#build-and-install-on-debian-or-ubuntu), [Fedora / RHEL](guides/fedora-rhel.md) or [Arch Linux](guides/arch.md) instructions.

## Build and install on Debian or Ubuntu

Use an amd64 evaluation machine with systemd. To upgrade an existing standalone evaluation, install the newer package with the same APT command below. APT preserves local configuration changes and restarts a running agent. Build on the target distribution so the native binaries match its C library. Use a Clang build that supports the BPF target.

### Install prerequisites and clone the repository

```sh
sudo apt-get update
sudo apt-get install build-essential clang pkg-config binutils dpkg-dev git
git clone https://github.com/darkaegis-security/darkaegis.git
cd darkaegis
```

### Build the evaluation package

Install LLVM 21 development files for the linker (on Ubuntu 26.04, `sudo apt-get install llvm-21-dev`). The build command below assumes the LLVM prefix is `/usr/lib/llvm-21`. Install the Rust toolchain manager (`rustup`) if needed. The userspace build was tested with Rust 1.95.0. The kernel collector uses the pinned nightly toolchain below and `bpf-linker` 0.11.1 with LLVM 21. Run the build as your ordinary user. The first build downloads Rust dependencies.

```sh
rustup toolchain install 1.95.0
rustup override set 1.95.0
rustup toolchain install nightly-2025-11-06 --component rust-src
LLVM_PREFIX=/usr/lib/llvm-21 PATH="/usr/lib/llvm-21/bin:$PATH" cargo install bpf-linker --version 0.11.1 --locked --no-default-features --features llvm-21
./scripts/build-deb.sh
```

### Install and start the agent

```sh
sudo apt install ./target/packages/darkaegis-agent_0.0.1~eval3~rc5_amd64.deb
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
```

After the configuration check succeeds, start the service and confirm that `dactl status` reports a running agent.

```sh
sudo systemctl enable --now darkaegis-agent
sudo dactl status
sudo dactl coverage
```

If startup fails, inspect the service log with `sudo journalctl -u darkaegis-agent -b -n 50`.

## Inspect a test alert

Create a labeled diagnostic to verify that you can generate, list, and inspect an alert with telemetry off. The first command returns its `alert_id`.

```sh
sudo dactl alerts test --severity informational --json
sudo dactl alerts recent --json
sudo dactl console
```

In the console, press **2** for **Alerts**, select the diagnostic with the arrow keys, and press **Enter** to inspect its evidence. To see the same evidence from the command line, run `sudo dactl alerts show ALERT_ID --json`, replacing `ALERT_ID` with the returned ID.

| Console key | Action |
| --- | --- |
| **1** / **2** / **3** | Open Overview / Alerts / Processes |
| **4** / **5** | Open Health / Defense |
| **6** | Search by SHA-256 and review local watches |
| **Esc** / **?** / **q** | Go back / show key bindings / quit |

## Enable local process collection

In the existing `[telemetry]` section of `/etc/darkaegis/darkaegis.toml`, change `processes = false` to `processes = true`. The package supplies the matching kernel object at the configured path.

```sh
sudoedit /etc/darkaegis/darkaegis.toml
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
```

After validation succeeds, restart the agent and open the console.

```sh
sudo systemctl restart darkaegis-agent
sudo dactl status
sudo dactl console
```

1. Press **4** for **Health** to see whether the kernel accepted the process collector. The configuration check above validates the settings. Collector health reports the runtime result.
2. Press **3** for **Processes**. In a second terminal, run `sleep 10` and look for the process while it runs. This demonstrates ordinary process activity.

For additional opt-in examples covering process, network, and filesystem metadata, see `packaging/examples/` in the source tree or the installed copies in `/usr/share/doc/darkaegis-agent/examples/`.

## Retain alerts across agent restarts

The in-memory alert list has a size limit, and alert details can be lost on restart. To retain full alerts locally, create the protected data directory and open the configuration.

```sh
sudo install -d -m 0700 -o root -g root /var/lib/darkaegis/alert-store
sudoedit /etc/darkaegis/darkaegis.toml
```

In the existing `[local_alert_store]` section, set `enabled = true`. Set `retention_days`, `max_records`, and `max_database_bytes` to suit the host. The packaged example sets a seven-day limit. Record and storage limits can remove older alerts sooner.

```sh
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
```

After validation succeeds, restart the agent, create a diagnostic, and check the local alert history.

```sh
sudo systemctl restart darkaegis-agent
sudo dactl alerts test --severity informational --json
sudo dactl alerts history --json
```

## Uninstall

For the RPM, follow the [Fedora and RHEL removal instructions](guides/fedora-rhel.md#troubleshooting-and-removal). On Arch, follow the [Arch removal instructions](guides/arch.md#removal). On Debian and Ubuntu, stop the service and remove the package to uninstall both tools. Local evidence under `/var/lib/darkaegis` is preserved for the administrator.

```sh
sudo systemctl disable --now darkaegis-agent
sudo apt remove darkaegis-agent
```

## Source checks and notices

Run the userspace tests from the checkout.

```sh
cargo test --locked --workspace
```

Individual source files and bundled dependencies carry their applicable notices.
