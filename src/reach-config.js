'use strict';
module.exports = {
  prefix: 'zovoRustBench',
  triesKey: 'zovoRustBench.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditRustBench', title: 'Audit Rust bench or timings', command: 'zovoRustBench.auditRustBench' },
    { id: 'diffRustBench', title: 'Compare two Rust bench traces', command: 'zovoRustBench.diffRustBench' },
    { id: 'exportRustBenchInventory', title: 'Export Rust bench inventory', command: 'zovoRustBench.exportRustBenchInventory' },
  ],
};
