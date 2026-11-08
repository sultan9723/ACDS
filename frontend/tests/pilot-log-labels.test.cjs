const { test } = require('node:test');
const assert = require('node:assert/strict');
const { build } = require('esbuild');
const { readFileSync } = require('node:fs');
const path = require('node:path');

async function bundle(contents, resolveDir, plugins = []) {
  const result = await build({ stdin: { contents, resolveDir, loader: 'jsx' },
    bundle: true, write: false, platform: 'node', format: 'cjs',
    define: { 'import.meta.env': '{}' }, plugins });
  const compiled = { exports: {} };
  new Function('module', 'exports', 'require', result.outputFiles[0].text)(compiled, compiled.exports, require);
  return compiled.exports;
}

test('failed or missing log verdict never becomes SAFE', async () => {
  const pages = path.join(__dirname, '../src/pages');
  const source = readFileSync(path.join(pages, 'Logs.jsx'), 'utf8');
  const { getSeverity } = await bundle(source + '\nexport { getSeverity };', pages);
  assert.equal(getSeverity({ event: 'error', is_threat: false }), 'UNKNOWN');
  assert.equal(getSeverity({ status: 'detection_failed', severity: 'SAFE' }), 'UNKNOWN');
  assert.equal(getSeverity({ details: { status: 'failed', severity: 'LOW' } }), 'UNKNOWN');
  assert.equal(getSeverity({}), 'UNKNOWN');
  assert.equal(getSeverity({ is_threat: false }), 'SAFE');
  assert.equal(getSeverity({ is_threat: true }), 'MEDIUM');
  assert.equal(getSeverity({ severity: 'HIGH' }), 'HIGH');
});

test('rendered resolved log does not invent automatic enforcement', async () => {
  const { render } = await bundle(`import React from 'react';
    import { renderToStaticMarkup } from 'react-dom/server';
    import Logs from './src/components/Dashboard/SystemActivityLogs.jsx';
    export const render = () => renderToStaticMarkup(React.createElement(Logs));`,
    path.join(__dirname, '..'), [{ name: 'synthetic-logs', setup(builder) {
      builder.onResolve({ filter: /DashboardContext$/ }, () => ({ path: 'context', namespace: 'fixture' }));
      builder.onLoad({ filter: /.*/, namespace: 'fixture' }, () => ({ contents:
        `export const useDashboard = () => ({activityLogs: [{id:'synthetic-log', event:'threat_resolved', details:{execution_mode:'simulated', action_taken:'quarantine'}}]});` }));
    }}]);
  const html = render();
  assert.doesNotMatch(html, /Threat resolved automatically/);
  assert.match(html, /simulated/i);
});
