'use strict';
// Offline parser and auditor for Cargo timings JSON, Criterion.rs benchmark estimates and cargo-bloat JSON reports.

const LOCAL_PATH_RE = /(?:^|[\s"'=:])((?:\/Users\/|\/home\/|[A-Za-z]:\\Users\\)[^\s"';,)]+)/;
const SECRET_RE = /(?:(?:CARGO_REGISTRY_TOKEN|API_KEY|API_TOKEN|SECRET|PASSWORD|AUTH_TOKEN|PRIVATE_KEY)\s*[:=]\s*['"]?[A-Za-z0-9._-]{8,}|(?:ghp|gho|github_pat)_[A-Za-z0-9_]{12,}|cio[A-Za-z0-9]{20,}|sk-(?:live|test|proj)-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|(?:postgres|mysql|mongodb):\/\/[^:\s]+:[^@\s]+@)/i;

function fmtSec(sec) {
  const v = Number(sec) || 0;
  if (v >= 60) return `${(v / 60).toFixed(2)} m`;
  if (v >= 1) return `${v.toFixed(2)} s`;
  if (v >= 0.001) return `${(v * 1000).toFixed(1)} ms`;
  return `${(v * 1e6).toFixed(1)} us`;
}

function fmtNs(ns) {
  const v = Number(ns) || 0;
  if (v >= 1e9) return `${(v / 1e9).toFixed(3)} s`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)} ms`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(2)} us`;
  return `${v.toFixed(1)} ns`;
}

function fmtBytes(b) {
  const v = Number(b) || 0;
  if (v >= 1048576) return `${(v / 1048576).toFixed(2)} MB`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${v} B`;
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function highestRisk(findings) {
  if (findings.some((f) => f.severity === 'error')) return 'error';
  if (findings.some((f) => f.severity === 'warning')) return 'warning';
  return 'ok';
}

function summarizeSecurity(findings) {
  const errs = findings.filter((f) => f.severity === 'error').length;
  const warns = findings.filter((f) => f.severity === 'warning').length;
  if (!errs && !warns) return 'ok';
  const parts = [];
  if (errs) parts.push(`${errs} error${errs === 1 ? '' : 's'}`);
  if (warns) parts.push(`${warns} warning${warns === 1 ? '' : 's'}`);
  return parts.join(', ');
}

function scanTextFindings(text, scope, line) {
  const out = [];
  if (!text) return out;
  if (SECRET_RE.test(text)) {
    out.push({
      severity: 'error',
      rule: 'EMBEDDED_SECRET',
      scope,
      line,
      message: `Potential registry token or credential embedded in ${scope}.`,
    });
  }
  const m = LOCAL_PATH_RE.exec(text);
  if (m) {
    out.push({
      severity: 'warning',
      rule: 'LOCAL_PATH_LEAK',
      scope,
      line,
      message: `Local workstation path leaked (${m[1].slice(0, 60)}).`,
    });
  }
  return out;
}

function parseCargoTimings(obj, fileName) {
  const units = Array.isArray(obj.units) ? obj.units : (Array.isArray(obj.crates) ? obj.crates : []);
  const sorted = units.slice().sort((a, b) => (Number(b.duration) || 0) - (Number(a.duration) || 0));
  const wallSec = sorted.reduce((mx, u) => Math.max(mx, (Number(u.start) || 0) + (Number(u.duration) || 0)), 0);
  const sumSec = sorted.reduce((s, u) => s + (Number(u.duration) || 0), 0) || 1;

  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let idx = 0;

  for (let i = 0; i < sorted.length; i += 1) {
    const u = sorted[i] || {};
    const name = u.version ? `${u.name || 'crate'} ${u.version}` : String(u.name || `unit-${i + 1}`);
    const mode = String(u.mode || u.target || 'lib');
    const durSec = Number(u.duration) || 0;
    const sharePct = `${Math.min(100, (durSec / sumSec) * 100).toFixed(1)}%`;
    const findings = [];

    if (durSec >= 15) {
      findings.push({ severity: 'error', rule: 'SLOW_CRATE_COMPILE', scope: name, line: i + 1, message: `Crate ${name} took ${fmtSec(durSec)} (>= 15 s).` });
    } else if (durSec >= 5) {
      findings.push({ severity: 'warning', rule: 'SLOW_CRATE_COMPILE', scope: name, line: i + 1, message: `Crate ${name} took ${fmtSec(durSec)} (>= 5 s).` });
    }
    if (/proc-macro|build-script|custom-build/i.test(`${mode} ${u.target || ''} ${name}`) && durSec >= 3) {
      findings.push({ severity: 'warning', rule: 'PROC_MACRO_BOTTLENECK', scope: name, line: i + 1, message: `Proc-macro or build-script ${name} stalled downstream crates for ${fmtSec(durSec)}.` });
    }
    findings.push(...scanTextFindings(JSON.stringify(u), name, i + 1));

    const risk = highestRisk(findings);
    const row = {
      index: idx,
      line: i + 1,
      name,
      scope: mode,
      kind: 'hotspot',
      badge: mode.toUpperCase().slice(0, 14),
      value: `${fmtSec(durSec)} (${sharePct})`,
      metricNum: durSec,
      sharePct,
      risk,
      security: summarizeSecurity(findings),
      errorCount: findings.filter((f) => f.severity === 'error').length,
      warningCount: findings.filter((f) => f.severity === 'warning').length,
      findings,
      attrs: {
        Crate: name,
        Mode: mode,
        Duration: fmtSec(durSec),
        StartSec: String(u.start != null ? u.start : 0),
        RmetaSec: u.rmeta_time != null ? fmtSec(u.rmeta_time) : '-',
        Features: Array.isArray(u.features) ? u.features.join(', ') : '-',
      },
      raw: JSON.stringify(u, null, 2),
    };
    rows.push(row);
    hotspots.push({ index: idx, name, scope: mode, selfSize: fmtSec(durSec), sharePct, risk });
    allFindings.push(...findings);
    idx += 1;
  }

  const metaFindings = scanTextFindings(JSON.stringify(obj.env || obj.profile || {}), fileName, 1);
  allFindings.push(...metaFindings);

  const metaItems = [
    { name: 'rustc_version', value: String(obj.rustc_version || obj.rustc || 'unknown') },
    { name: 'profile', value: String(obj.profile || 'release') },
    { name: 'units_compiled', value: String(sorted.length) },
    { name: 'wall_clock_time', value: fmtSec(wallSec) },
    { name: 'effective_parallelism', value: wallSec > 0 ? `${(sumSec / wallSec).toFixed(2)}x` : '1.00x' },
  ];
  for (const m of metaItems) {
    const row = {
      index: idx,
      line: 1,
      name: m.name,
      scope: fileName,
      kind: 'runtime',
      badge: 'CARGO',
      value: m.value,
      metricNum: 0,
      sharePct: '-',
      risk: 'ok',
      security: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { Metric: m.name, Value: m.value },
      raw: JSON.stringify(m, null, 2),
    };
    rows.push(row);
    runtime.push({ index: idx, badge: 'CARGO', name: m.name, scope: fileName, value: m.value });
    idx += 1;
  }

  return {
    meta: {
      format: 'Cargo Build Timings',
      duration: fmtSec(wallSec),
      totalNum: wallSec,
      unitCount: sorted.length,
    },
    totalLines: sorted.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((f) => f.severity === 'error').length,
      findingWarnings: allFindings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseCriterion(obj, fileName) {
  const list = Array.isArray(obj.benchmarks)
    ? obj.benchmarks
    : [{ id: obj.id || fileName.replace(/\.criterion\.json$/i, ''), ...obj }];

  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let totalMedianNs = 0;
  let idx = 0;

  for (let i = 0; i < list.length; i += 1) {
    const b = list[i] || {};
    const name = String(b.id || b.name || `bench-${i + 1}`);
    const medianNs = Number((b.median && b.median.point_estimate) || (b.mean && b.mean.point_estimate) || 0);
    const stdDevNs = Number((b.std_dev && b.std_dev.point_estimate) || 0);
    const changePct = b.change && b.change.median && typeof b.change.median.point_estimate === 'number'
      ? b.change.median.point_estimate * 100
      : (typeof b.change_pct === 'number' ? b.change_pct : null);
    totalMedianNs += medianNs;

    const findings = [];
    if (changePct != null && changePct >= 10) {
      findings.push({ severity: 'error', rule: 'BENCHMARK_REGRESSION', scope: name, line: i + 1, message: `Benchmark ${name} regressed by +${changePct.toFixed(1)}% (>= +10%).` });
    } else if (changePct != null && changePct >= 5) {
      findings.push({ severity: 'warning', rule: 'BENCHMARK_REGRESSION', scope: name, line: i + 1, message: `Benchmark ${name} regressed by +${changePct.toFixed(1)}% (>= +5%).` });
    }
    if (medianNs > 0 && (stdDevNs / medianNs) >= 0.15) {
      findings.push({ severity: 'warning', rule: 'HIGH_BENCHMARK_VARIANCE', scope: name, line: i + 1, message: `High variance (${((stdDevNs / medianNs) * 100).toFixed(1)}% CV) in ${name}.` });
    }
    findings.push(...scanTextFindings(JSON.stringify(b), name, i + 1));

    const changeLabel = changePct == null ? 'baseline' : `${changePct >= 0 ? '+' : ''}${changePct.toFixed(1)}%`;
    const risk = highestRisk(findings);
    const row = {
      index: idx,
      line: i + 1,
      name,
      scope: String(b.group || 'criterion'),
      kind: 'hotspot',
      badge: 'BENCH',
      value: `${fmtNs(medianNs)} (${changeLabel})`,
      metricNum: medianNs,
      sharePct: changeLabel,
      risk,
      security: summarizeSecurity(findings),
      errorCount: findings.filter((f) => f.severity === 'error').length,
      warningCount: findings.filter((f) => f.severity === 'warning').length,
      findings,
      attrs: {
        Benchmark: name,
        Median: fmtNs(medianNs),
        StdDev: fmtNs(stdDevNs),
        Change: changeLabel,
      },
      raw: JSON.stringify(b, null, 2),
    };
    rows.push(row);
    hotspots.push({ index: idx, name, scope: row.scope, selfSize: fmtNs(medianNs), sharePct: changeLabel, risk });
    allFindings.push(...findings);
    idx += 1;
  }

  const summaryRow = {
    index: idx,
    line: 1,
    name: 'criterion_summary',
    scope: fileName,
    kind: 'runtime',
    badge: 'CRITERION',
    value: `${list.length} benchmark${list.length === 1 ? '' : 's'} · ${fmtNs(totalMedianNs)} sum`,
    metricNum: 0,
    sharePct: '-',
    risk: 'ok',
    security: 'ok',
    errorCount: 0,
    warningCount: 0,
    findings: [],
    attrs: { Benchmarks: String(list.length), TotalMedian: fmtNs(totalMedianNs) },
    raw: JSON.stringify({ benchmarks: list.length, totalMedianNs }, null, 2),
  };
  rows.push(summaryRow);
  runtime.push({ index: idx, badge: 'CRITERION', name: summaryRow.name, scope: fileName, value: summaryRow.value });

  return {
    meta: {
      format: 'Criterion.rs Benchmark',
      duration: `${list.length} benches`,
      totalNum: totalMedianNs,
      unitCount: list.length,
    },
    totalLines: list.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((f) => f.severity === 'error').length,
      findingWarnings: allFindings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseCargoBloat(obj, fileName) {
  const fileSize = Number(obj['file-size'] || obj.file_size || 0);
  const textSize = Number(obj['text-section-size'] || obj.text_section_size || fileSize || 1);
  const items = Array.isArray(obj.functions) && obj.functions.length ? obj.functions : (Array.isArray(obj.crates) ? obj.crates : []);
  const sorted = items.slice().sort((a, b) => (Number(b.size) || 0) - (Number(a.size) || 0));

  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let idx = 0;

  for (let i = 0; i < sorted.length; i += 1) {
    const it = sorted[i] || {};
    const name = String(it.name || `symbol-${i + 1}`);
    const crateName = String(it.crate || 'std');
    const size = Number(it.size) || 0;
    const pct = (size / textSize) * 100;
    const sharePct = `${pct.toFixed(1)}%`;
    const findings = [];

    if (size >= 1048576 || pct >= 25) {
      findings.push({ severity: 'error', rule: 'BINARY_SIZE_BLOAT', scope: name, line: i + 1, message: `${name} occupies ${fmtBytes(size)} (${sharePct} of .text).` });
    } else if (size >= 262144 || pct >= 10) {
      findings.push({ severity: 'warning', rule: 'BINARY_SIZE_BLOAT', scope: name, line: i + 1, message: `${name} occupies ${fmtBytes(size)} (${sharePct} of .text).` });
    }
    findings.push(...scanTextFindings(JSON.stringify(it), name, i + 1));

    const risk = highestRisk(findings);
    const row = {
      index: idx,
      line: i + 1,
      name,
      scope: crateName,
      kind: 'hotspot',
      badge: crateName.slice(0, 14),
      value: `${fmtBytes(size)} (${sharePct})`,
      metricNum: size,
      sharePct,
      risk,
      security: summarizeSecurity(findings),
      errorCount: findings.filter((f) => f.severity === 'error').length,
      warningCount: findings.filter((f) => f.severity === 'warning').length,
      findings,
      attrs: {
        Symbol: name,
        Crate: crateName,
        Size: fmtBytes(size),
        TextShare: sharePct,
      },
      raw: JSON.stringify(it, null, 2),
    };
    rows.push(row);
    hotspots.push({ index: idx, name, scope: crateName, selfSize: fmtBytes(size), sharePct, risk });
    allFindings.push(...findings);
    idx += 1;
  }

  const metaItems = [
    { name: 'binary_file_size', value: fmtBytes(fileSize) },
    { name: 'text_section_size', value: fmtBytes(textSize) },
    { name: 'entries_analyzed', value: String(sorted.length) },
  ];
  for (const m of metaItems) {
    const row = {
      index: idx,
      line: 1,
      name: m.name,
      scope: fileName,
      kind: 'runtime',
      badge: 'BLOAT',
      value: m.value,
      metricNum: 0,
      sharePct: '-',
      risk: 'ok',
      security: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { Metric: m.name, Value: m.value },
      raw: JSON.stringify(m, null, 2),
    };
    rows.push(row);
    runtime.push({ index: idx, badge: 'BLOAT', name: m.name, scope: fileName, value: m.value });
    idx += 1;
  }

  return {
    meta: {
      format: 'cargo-bloat Binary Report',
      duration: fmtBytes(textSize),
      totalNum: textSize,
      unitCount: sorted.length,
    },
    totalLines: sorted.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((f) => f.severity === 'error').length,
      findingWarnings: allFindings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseRustBench(input, fileName = 'workspace.cargo-timings.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const trimmed = text.trim();
  if (!trimmed) throw new Error(`Empty Rust timing or benchmark file: ${fileName}`);

  let json;
  try {
    json = JSON.parse(trimmed);
  } catch (e) {
    throw new Error(`Could not parse ${fileName} as JSON: ${e.message}`);
  }

  if (json && typeof json === 'object') {
    if (Array.isArray(json.units) || (Array.isArray(json.crates) && !json['text-section-size'] && !json['file-size'])) {
      return parseCargoTimings(json, fileName);
    }
    if (json['text-section-size'] != null || json['file-size'] != null || Array.isArray(json.functions)) {
      return parseCargoBloat(json, fileName);
    }
    if (Array.isArray(json.benchmarks) || json.median || json.mean) {
      return parseCriterion(json, fileName);
    }
  }

  throw new Error(`Unsupported Rust timings, Criterion or cargo-bloat JSON structure in ${fileName}.`);
}

function buildAuditMarkdown(entries) {
  const lines = ['# Rust Bench & Timings Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files audited:** ${entries.length}`);
  lines.push(`- **Total errors:** ${totalErrors}`);
  lines.push(`- **Total warnings:** ${totalWarnings}`, '');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName}`, '');
    lines.push(`- **Format:** ${p.meta.format}`);
    lines.push(`- **Total:** ${p.meta.duration}`);
    lines.push(`- **Entries:** ${p.stats.hotspotCount} crates/benches/symbols, ${p.stats.runtimeCount} metadata rows`);
    lines.push(`- **Findings:** ${p.stats.findingErrors} error(s), ${p.stats.findingWarnings} warning(s)`, '');
    if (p.hotspots.length) {
      lines.push('### Top Hotspots', '', '| Name | Scope | Value | Share / Delta | Risk |', '| --- | --- | --- | --- | --- |');
      for (const h of p.hotspots.slice(0, 10)) {
        lines.push(`| ${h.name} | ${h.scope} | ${h.selfSize} | ${h.sharePct} | ${h.risk} |`);
      }
      lines.push('');
    }
    if (p.findings.length) {
      lines.push('### Findings', '');
      for (const f of p.findings) {
        lines.push(`- **[${f.severity.toUpperCase()}] \`${f.rule}\`** (${f.scope}): ${f.message}`);
      }
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# Rust Bench & Timings Diff',
    '',
    `- **Baseline:** ${leftName} (${left.meta.format}, ${left.meta.duration}, ${left.stats.findingErrors} errors / ${left.stats.findingWarnings} warnings)`,
    `- **Target:** ${rightName} (${right.meta.format}, ${right.meta.duration}, ${right.stats.findingErrors} errors / ${right.stats.findingWarnings} warnings)`,
    '',
    '## Entry Changes',
    '',
    '| Name | Baseline | Target | Status |',
    '| --- | --- | --- | --- |',
  ];
  const lMap = new Map(left.hotspots.map((h) => [h.name, h]));
  const rMap = new Map(right.hotspots.map((h) => [h.name, h]));
  const allNames = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).slice(0, 40);
  for (const n of allNames) {
    const a = lMap.get(n);
    const b = rMap.get(n);
    const status = !a ? 'added' : (!b ? 'removed' : (a.selfSize === b.selfSize ? 'unchanged' : 'changed'));
    lines.push(`| ${n} | ${a ? a.selfSize : '-'} | ${b ? b.selfSize : '-'} | ${status} |`);
  }
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Rust Bench & Timings Inventory: ${fileName}`,
    '',
    `- **Format:** ${parsed.meta.format}`,
    `- **Total:** ${parsed.meta.duration}`,
    `- **Errors / Warnings:** ${parsed.stats.findingErrors} / ${parsed.stats.findingWarnings}`,
    '',
    '| # | Badge | Name | Scope | Value | Risk | Status |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.index} | ${r.badge} | ${r.name} | ${r.scope} | ${r.value} | ${r.risk} | ${r.security} |`);
  }
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const out = ['index,line,name,scope,kind,badge,value,risk,security'];
  for (const r of parsed.rows) {
    out.push([r.index, r.line, r.name, r.scope, r.kind, r.badge, r.value, r.risk, r.security].map(csvCell).join(','));
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseRustBench,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
