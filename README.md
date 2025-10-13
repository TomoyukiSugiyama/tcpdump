# tcpdump

`tcpdump` is a Rust-based network tracing tool that uses eBPF to capture packet
data from the Linux kernel and render it in an interactive terminal UI. The
user-space application loads the eBPF programs, streams packet metadata and
payloads in real time, and presents them with scrolling, detail, and raw byte
panes for richer inspection than the classic `tcpdump` CLI. Because it relies on
eBPF, the program must run on Linux with root privileges.

![tcpdump demo](docs/assets/tcpdump-demo.gif)

## Prerequisites

1. stable rust toolchains: `rustup toolchain install stable`
1. nightly rust toolchains: `rustup toolchain install nightly --component rust-src`
1. rustup target: `rustup target add aarch64-unknown-linux-musl`
1. (if cross-compiling) LLVM: (e.g.) `brew install llvm` (on macOS)
1. (if cross-compiling) C toolchain: (e.g.) [`brew install filosottile/musl-cross/musl-cross`](https://github.com/FiloSottile/homebrew-musl-cross) (on macOS)
1. bpf-linker: `cargo install bpf-linker` (`--no-default-features` on macOS)

## Build & Run

The repository includes `.cargo/config.toml`, which pins the default target to `aarch64-unknown-linux-musl` and selects the appropriate musl linker. Build the release binary with:

```shell
cargo build --release
```

This produces `target/aarch64-unknown-linux-musl/release/tcpdump`, a statically linked Linux ARM64 binary ready to copy to your target host. When executing on a Linux machine that satisfies the prerequisites, run:

```shell
cargo run --release -- --iface <interface> [--port <tcp-port>]
```

- `--iface/-i` (default `enp0s1`): network interface on which the XDP program is
  attached. Pass whatever interface name is present on the target host, e.g.
  `eth0`, `wlan0`, or `ens3`.
- `--port`: optional TCP port filter. When set, only TCP packets whose source or
  destination port matches the value are forwarded to the UI.
- While the UI is running, press `f` to edit the TCP port filter interactively.
  Type digits to set a new port, press `Enter` to apply it (or leave empty to
  clear the filter), and `Esc` to cancel.

Cargo build scripts take care of compiling the eBPF artifacts and embedding them into the final executable.

## Cross-compiling on macOS

Cross compilation works on both Intel and Apple Silicon Macs. Because the default target is already `aarch64-unknown-linux-musl`, the standard `cargo build --release` command is sufficient. To build for another architecture, override the target explicitly, for example:

```shell
cargo build --release --target x86_64-unknown-linux-gnu
```

The resulting artifact can be copied to a Linux server or VM and run there.

### Create an Ubuntu VM with Multipass

1. Install Multipass by following the official documentation for your operating system: <https://documentation.ubuntu.com/multipass/latest/tutorial/>
2. Launch a lightweight Ubuntu 24.04 VM and confirm it is running:

   ```shell
   multipass launch --name ubuntu-2404 --cpus 1 --memory 1G --disk 5G 24.04
   multipass ls
   ```

   The `multipass ls` command lists running and stopped instances.

### Transfer the `tcpdump` Binary to the VM

Copy the built `tcpdump` binary into the VM user's home directory as `~/tcpdump`:

```shell
multipass transfer target/aarch64-unknown-linux-musl/release/tcpdump ubuntu-2404:tcpdump
```

### Run `tcpdump` Inside the VM

Invoke `tcpdump` with elevated privileges so it can load eBPF programs and capture events:

```shell
multipass exec ubuntu-2404 -- bash -c 'sudo ./tcpdump'
```

Or open an interactive shell and run it manually:

```shell
multipass shell ubuntu-2404
sudo ./tcpdump
```

While running, the program prints `Waiting for Ctrl-C...`. Press `Ctrl-C` (or one of the
exit keys below) to stop it.

#### Interactive UI controls

The three panes (packets, details, raw bytes) are always visible. The one with a yellow
border has keyboard focus.

- `Tab` / `Right`: Move focus to the next pane.
- `Shift-Tab` / `Left`: Move focus to the previous pane.
- `1` / `2` / `3`: Jump focus directly to the packets, details, or raw panes.
- `Up` / `Down`: With the packet pane focused, move the selection by one row; with the raw
  pane focused, scroll the hexdump one line at a time.
- `PgUp` / `PgDn`: Move the selection (packets) or scroll (raw pane) by ten lines.
- `Home` / `End`: Jump to the first / last packet when packets are focused, or to the top /
  bottom of the hexdump when raw bytes are focused.
- `q`, `Q`, `Esc`, or `Ctrl-C`: Exit the program.
- The details pane shows decoded metadata for the selected packet, and the raw pane shows
  the corresponding hexdump.

## License

With the exception of eBPF code, tcpdump is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
