# Aether Rust — Linux Pressure Observatory

Independent Rust 2024 implementation of Aether 2.0. GPLv3. Read-only Linux telemetry; no root required. Dependencies: serde, serde_json and ctrlc.

## Build

```sh
cargo build --release
cargo test
```

## Usage

```sh
cargo run --release -- --watch --interval 2s
cargo run --release -- --groups system.slice,user.slice --watch --eco
cargo run --release -- --count 10 --export report.json
cargo run --release -- --count 3 --format jsonl --export pressure.csv
cargo run --release -- --doctor
```

Default: one sample. `--history` retains 1–3600 samples (default 120). `--plain` disables color; `--eco` enforces a minimum five-second interval. Interval accepts whole seconds with optional s suffix. JSON and JSONL exports contain all telemetry; CSV contains PSI only. Export replaces the destination using a private temporary file and rename. SIGINT/SIGTERM request graceful shutdown. Cgroup paths are relative to /sys/fs/cgroup, maximum 16. Canonical path checks are not race-proof against concurrent privileged filesystem changes.

PSI measures stall time, not utilization. Missing data is N/A; system CPU full is not meaningful. Counter rates require two samples and suppress resets. Thermal zones may be absent in VMs. History statistics describe retained valid samples, not time-weighted averages. JSON uses epoch milliseconds rather than original Go RFC3339 timestamps; schemas are not identical. No live tunnel or system modifications are performed.
