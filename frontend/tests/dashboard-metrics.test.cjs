const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync, build } = require('esbuild');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');

// Bundle the real API client; a transport adapter supplies responses without a server.
const directory = mkdtempSync(path.join(tmpdir(), 'acds-metrics-'));
const output = path.join(directory, 'api.cjs');
buildSync({
  entryPoints: [path.join(__dirname, '../src/utils/api.js')],
  outfile: output, bundle: true, platform: 'node', format: 'cjs',
  define: { 'import.meta.env': '{"VITE_USE_MOCK":"true"}' },
});
global.localStorage = { getItem: () => null, removeItem: () => {} };
const api = require(output);
after(() => rmSync(directory, { recursive: true, force: true }));

test('dashboard metrics use API data even when the old mock toggle is enabled', async () => {
  const requests = [];
  const snapshot = { accuracy: 0, accuracy_history: [{ date: '2025-12-11', accuracy: 0 }],
    confusion_matrix: { tp: 0, fp: 0, fn: 0, tn: 5 }, model_loaded: false };
  api.default.defaults.adapter = async (config) => {
    requests.push(config.url);
    return { data: snapshot, status: 200, headers: {}, config };
  };
  assert.deepEqual(await api.fetchAccuracyOverTime(), snapshot.accuracy_history);
  assert.deepEqual(await api.fetchConfusionMatrix(), snapshot.confusion_matrix);
  assert.equal((await api.fetchModelStatus()).model_loaded, false);
  assert.equal(requests.length, 3);
});

test('missing dashboard metric fields do not become mock metrics', async () => {
  api.default.defaults.adapter = async (config) => ({ data: {}, status: 200, headers: {}, config });
  assert.deepEqual(await api.fetchAccuracyOverTime(), []);
  assert.equal(await api.fetchConfusionMatrix(), null);
  assert.deepEqual(await api.fetchModelLogs(), []);
});

test('failed requests expose unavailable data rather than invented dashboard values', async () => {
  api.default.defaults.adapter = async (config) => {
    throw Object.assign(new Error('Unavailable'), { config, response: { status: 503 } });
  };
  const previous = console.error;
  console.error = () => {};
  try {
    assert.equal(await api.fetchStats(), null);
    assert.equal(await api.fetchModelStatus(), null);
    assert.equal(await api.fetchSystemHealth(), null);
    assert.equal(await api.fetchConfusionMatrix(), null);
    assert.deepEqual(await api.fetchAccuracyOverTime(), []);
    assert.deepEqual(await api.fetchThreatsOverTime(), []);
    assert.deepEqual(await api.fetchThreatTypes(), []);
    assert.deepEqual(await api.fetchModelLogs(), []);
  } finally {
    console.error = previous;
  }
});

test('dashboard renders missing telemetry as degraded and keeps zero historical accuracy', async () => {
  const rendered = path.join(directory, 'dashboard.cjs');
  await build({
    stdin: {
      contents: `import React from 'react';
        import {renderToStaticMarkup} from 'react-dom/server';
        import Dashboard from './src/pages/Dashboard.jsx';
        export const render = () => renderToStaticMarkup(React.createElement(Dashboard));`,
      resolveDir: path.join(__dirname, '..'),
    },
    outfile: rendered, bundle: true, platform: 'node', format: 'cjs',
    define: { 'import.meta.env': '{}' },
    plugins: [{ name: 'isolated-dashboard-context', setup(builder) {
      builder.onResolve({ filter: /DashboardContext$/ }, () => ({ path: 'context', namespace: 'fixture' }));
      builder.onLoad({ filter: /.*/, namespace: 'fixture' }, () => ({
        contents: 'export const useDashboard = () => globalThis.dashboardFixture;',
      }));
    } }],
  });
  const { render } = require(rendered);
  global.dashboardFixture = { stats: { accuracy: null, activeThreats: null } };
  let html = render();
  assert.match(html, /Telemetry Degraded/);
  assert.match(html, /Unavailable/);
  assert.doesNotMatch(html, /No active threats are currently reported/);
  assert.doesNotMatch(html, /Containment and response actions/);
  assert.doesNotMatch(html, /97\.2|Protected/);
  global.dashboardFixture = {
    stats: { accuracy: 0, activeThreats: 0, autoResolved: 0 },
    modelStatus: { last_trained: '2025-12-11', model_loaded: false },
    systemHealth: { overall_status: 'degraded' },
    liveThreats: [{ id: 'a-persisted-resolved-threat', severity: 'LOW' }],
  };
  html = render();
  assert.match(html, /Historical Evaluation Accuracy/);
  assert.match(html, /0\.00%/);
  assert.match(html, /2025-12-11/);
  assert.match(html, /Telemetry Degraded/);
  assert.doesNotMatch(html, /Protected/);
  assert.doesNotMatch(html, /validate automated containment/);
  delete global.dashboardFixture;
});
