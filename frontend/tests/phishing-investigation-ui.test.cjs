const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync } = require('esbuild');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');

const directory = mkdtempSync(path.join(tmpdir(), 'acds-phishing-ui-'));
const pageSource = readFileSync(path.join(__dirname, '../src/pages/PhishingModule.jsx'), 'utf8');
const detailsSource = readFileSync(path.join(__dirname, '../src/components/Dashboard/IncidentDetails.jsx'), 'utf8');
const output = path.join(directory, 'phishing-page.cjs');
buildSync({
  entryPoints: [path.join(__dirname, '../src/pages/PhishingModule.jsx')],
  outfile: output,
  bundle: true,
  platform: 'node',
  format: 'cjs',
  define: { 'import.meta.env': '{}' },
});
global.localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
const page = require(output);
rmSync(directory, { recursive: true, force: true });

test('selected scan normalization preserves exact sample and report identity', () => {
  const normalized = page.normalizeTestRunEmail({
    scan_id: 'SCAN-1', sample_id: 'RUN-1-001', report_id: 'RPT-1',
    sender: 'sender@example.com', subject: 'Subject', content: 'plain body',
    is_phishing: true, confidence: 91, evidence: ['URL extracted'],
  });
  assert.equal(normalized.scan_id, 'SCAN-1');
  assert.equal(normalized.sample_id, 'RUN-1-001');
  assert.equal(normalized.report_id, 'RPT-1');
  assert.equal(normalized.content, 'plain body');
});

test('investigation details expose collapsed execution data and visible errors', () => {
  assert.match(pageSource, /View execution details/);
  assert.match(pageSource, /setRunError\("Unable to read saved phishing workflow status/);
  assert.match(pageSource, /Retry status/);
  assert.match(pageSource, /report_id: email\?\.report_id \|\| threat\.report_id/);
  assert.match(detailsSource, /Supporting indicators/);
  assert.match(detailsSource, /Extracted indicators are rule-derived signals/);
  assert.match(detailsSource, /Download matching incident PDF/);
});
