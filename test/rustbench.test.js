'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseRustBench,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/rustbench');
const { RustBenchViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLE_DIR = path.join(__dirname, '..', 'samples');

test('parses Cargo timings JSON with slow crates, proc-macro stalls, local paths and secrets', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'workspace.cargo-timings.json'));
  const parsed = parseRustBench(buf, 'workspace.cargo-timings.json');
  assert.equal(parsed.meta.format, 'Cargo Build Timings');
  assert.equal(parsed.hotspots.length, 5);
  assert.ok(parsed.findings.some((f) => f.rule === 'SLOW_CRATE_COMPILE' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'PROC_MACRO_BOTTLENECK' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'EMBEDDED_SECRET' && f.severity === 'error'));
});

test('parses Criterion.rs benchmark estimates with regression and variance findings', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'estimates.criterion.json'));
  const parsed = parseRustBench(buf, 'estimates.criterion.json');
  assert.equal(parsed.meta.format, 'Criterion.rs Benchmark');
  assert.equal(parsed.hotspots.length, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'BENCHMARK_REGRESSION' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'HIGH_BENCHMARK_VARIANCE' && f.severity === 'warning'));
});

test('parses cargo-bloat JSON with binary size bloat findings', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'release.cargo-bloat.json'));
  const parsed = parseRustBench(buf, 'release.cargo-bloat.json');
  assert.equal(parsed.meta.format, 'cargo-bloat Binary Report');
  assert.equal(parsed.hotspots.length, 3);
  assert.ok(parsed.findings.some((f) => f.rule === 'BINARY_SIZE_BLOAT' && f.severity === 'error'));
});

test('view model filters by text, kind and findings and returns detail', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'workspace.cargo-timings.json'));
  const parsed = parseRustBench(buf, 'workspace.cargo-timings.json');
  const vm = new RustBenchViewModel(parsed, 'workspace.cargo-timings.json', buf.length);
  assert.equal(vm.count(), parsed.rows.length);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 3);
  assert.ok(vm.setFilter({ text: 'serde_derive' }) >= 1);
  const d = vm.detail(parsed.rows[0].index);
  assert.ok(d && d.attrs && d.raw);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const a = parseRustBench(fs.readFileSync(path.join(SAMPLE_DIR, 'workspace.cargo-timings.json')), 'workspace.cargo-timings.json');
  const b = parseRustBench(fs.readFileSync(path.join(SAMPLE_DIR, 'estimates.criterion.json')), 'estimates.criterion.json');
  const audit = buildAuditMarkdown([{ fileName: 'workspace.cargo-timings.json', parsed: a }]);
  const diff = buildDiffMarkdown('workspace.cargo-timings.json', a, 'estimates.criterion.json', b);
  const invMd = buildInventoryMarkdown(a, 'workspace.cargo-timings.json');
  const invCsv = buildInventoryCsv(a);
  assert.ok(audit.includes('# Rust Bench & Timings Audit'));
  assert.ok(diff.includes('# Rust Bench & Timings Diff'));
  assert.ok(invMd.includes('engine_core'));
  assert.ok(invCsv.startsWith('index,line,name,scope,kind,badge,value,risk,security'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 'workspace.cargo-timings.json', nonce: 'abc123' });
  assert.ok(html.includes(csp('vscode-webview://x', 'abc123')));
  assert.ok(html.includes('nonce="abc123"'));
});
