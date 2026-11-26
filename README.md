# DarkAegis for Linux

DarkAegis observes selected activity on one Linux host and produces local,
rule-based security findings. The package contains the `darkaegis-agent`
system service and its matching `dactl` command and terminal console. They communicate through a protected
Unix socket. This source release is for evaluation.

**Personal, noncommercial use is free.** You can use both tools on your own
devices for personal purposes without an account, subscription, or activation.

**Business production use requires a paid DarkAegis endpoint license.**
This applies when you use either tool to protect systems for your business,
employer, or client, including on a personally owned device. An organization
may evaluate the software for less than 32 consecutive calendar days under
the evaluation license. [Personal Use Grant](PERSONAL-USE-GRANT.md) ·
[Evaluation license](LICENSE.md)

## Build and install on Debian or Ubuntu

Use an amd64 evaluation machine with systemd. Build on the target distribution
so the native binaries match its C library. Start from a machine that does
not already have a DarkAegis installation. From an account with access to
this repository, install the build prerequisites, clone it, and enter the checkout.

```sh
sudo apt-get update
sudo apt-get install build-essential clang pkg-config binutils dpkg-dev git
git clone https://github.com/darkaegis-security/darkaegis.git
cd darkaegis
```

Install the Rust toolchain manager (`rustup`) if needed. The userspace build
was tested with Rust 1.95.0. The kernel collector uses a pinned nightly and
`bpf-linker` 0.11.1 with LLVM 21. Make sure your Clang supports the BPF target.
The first build downloads Rust dependencies. Build as your ordinary user.

```sh
rustup toolchain install 1.95.0
rustup override set 1.95.0
rustup toolchain install nightly-2025-11-06 --component rust-src
cargo install bpf-linker --version 0.11.1 --locked --no-default-features --features llvm-21
./scripts/build-deb.sh
sudo apt install ./target/packages/darkaegis-agent_0.0.1~eval1_amd64.deb
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
sudo systemctl enable --now darkaegis-agent
sudo dactl status
```

The package installs a conservative configuration with telemetry and enforcement
off. On first start, `dactl status` should report a running agent. If startup
fails, inspect `sudo journalctl -u darkaegis-agent -b -n 50`.

## Generate and investigate a first alert

```sh
sudo dactl alerts test --severity informational --json
sudo dactl alerts recent --json
sudo dactl console
```

The first command creates a labeled diagnostic and returns its `alert_id`.
Press **2** for Alerts, select the diagnostic with the arrow keys, and press
**Enter** for details. For the same evidence from the command line, run
`sudo dactl alerts show ALERT_ID --json` with the ID from the first command.
Press **Esc** to go back, **?** for the current key bindings, and **q** to quit.
**1** opens Overview, **3** Processes, **4** Health, and **5** Defense.

## Enable local process collection

Edit `/etc/darkaegis/darkaegis.toml` and change `processes = false` to
`processes = true` under `[telemetry]`. The package supplies the matching
kernel object at the path in that section. Validate before restarting.

```sh
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
sudo systemctl restart darkaegis-agent
sudo dactl status
```

Open **3** in the console, then run `sleep 10` in a second terminal to produce
ordinary process activity. Check **4** for collector health. A successful
configuration check verifies the settings. The running agent reports whether
the kernel accepted the selected collectors. Additional opt-in examples for
process, network, and filesystem metadata are in `packaging/examples/`, also
installed under `/usr/share/doc/darkaegis-agent/examples/`.

## Retain alerts across agent restarts

In-memory alert details are bounded and can be lost on restart. To retain
full alerts locally, create the protected data directory and set
`enabled = true` in the existing `[local_alert_store]` section. Set
`retention_days`, `max_records`, and `max_database_bytes` to suit the host.
The packaged example sets a seven-day limit. Storage limits can remove older
alerts sooner.

```sh
sudo install -d -m 0700 -o root -g root /var/lib/darkaegis/alert-store
sudoedit /etc/darkaegis/darkaegis.toml
sudo dactl config check --config /etc/darkaegis/darkaegis.toml
sudo systemctl restart darkaegis-agent
sudo dactl alerts test --severity informational --json
sudo dactl alerts history --json
```

To stop the evaluation and uninstall both tools, run
`sudo systemctl disable --now darkaegis-agent` followed by
`sudo apt remove darkaegis-agent`. Local evidence under `/var/lib/darkaegis`
is preserved for the administrator.

## Source checks and notices

Run `cargo test --locked --workspace` for the userspace tests.
Individual source files and bundled dependencies carry their applicable
notices.
