# Rust Bench & Timings Viewer for VS Code

Inspect Rust `cargo build --timings` JSON exports, Criterion.rs benchmark estimates and `cargo-bloat` binary-size reports locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Cargo build timing profiles, Criterion statistical summaries and `cargo-bloat` symbol dumps explain why Rust workspaces take minutes to compile, which benchmarks regressed between commits and which monomorphized crates inflate binary size. This extension parses all three JSON formats statically in plain JavaScript without spawning `cargo` or uploading build logs to an external dashboard.

![Rust Bench & Timings Viewer showing slow crate compilations, proc-macro bottlenecks, stats and findings](https://github.com/theluckystrike/zovo-rust-bench-timings-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Cargo compilation timing reports (`*.cargo-timings.json`, `*.rustbench.json`).
- Criterion.rs benchmark estimates and change reports (`*.criterion.json`).
- `cargo-bloat` crate and function size JSON reports (`*.cargo-bloat.json`).

## The free part

- Summary bar shows report dialect, total compile time or binary size, hot crates or benchmarks, metadata counters and findings.
- Main table lists every parsed crate unit, benchmark estimate or bloated symbol with duration or bytes, share and risk status.
- Hot Crates & Benches view isolates slow crate compilations, regressed benchmarks and largest `.text` symbols.
- Build Metadata view shows parallelism estimates, profile flags, `.text` section totals and crate counts.
- Findings view flags slow crate builds, proc-macro compile stalls, Criterion latency regressions, high benchmark variance, binary bloat hotspots, local workstation paths and embedded tokens in build environment logs.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown build and benchmark audit for one report or a folder, compare two Cargo timings or Criterion reports in Markdown to catch regressions, or export Markdown and CSV crate, benchmark and finding inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw Cargo timing JSON, Criterion confidence-interval objects and `cargo-bloat` function arrays bury critical-path crates and regression percentages inside nested JSON blocks. Opening them in a local table viewer surfaces compile stalls, latency spikes and leaked environment tokens right away inside your editor.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-rust-bench-timings-viewer/](https://vscode.zovo.one/extensions/zovo-rust-bench-timings-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [Cargo.toml & Workspace Viewer](https://open-vsx.org/extension/zovo/zovo-cargo-toml-viewer)
- [Rust Deny & Clippy Viewer](https://open-vsx.org/extension/zovo/zovo-rust-deny-config-viewer)
- [Perf & Valgrind Trace Viewer](https://open-vsx.org/extension/zovo/zovo-perf-valgrind-viewer)
