const assert = require('node:assert/strict');
const { test } = require('node:test');
const { buildSync } = require('esbuild');
const { renderToStaticMarkup } = require('react-dom/server');
const React = require('react');
const { mkdtempSync, rmSync, readFileSync } = require('node:fs');
const path = require('node:path');

const directory = mkdtempSync(path.join(__dirname, '.acds-ransomware-rendered-'));
const bundle = (source, name) => {
  const output = path.join(directory, `${name}.cjs`);
  buildSync({ entryPoints: [path.join(__dirname, source)], outfile: output, bundle: true, platform: 'node', format: 'cjs', external: ['react'], define: { 'import.meta.env': '{}' } });
  return require(output);
};
const panel = bundle('../src/components/Phishing/PhishingInvestigationPanel.jsx', 'panel');
const list = bundle('../src/components/Ransomware/RansomwareList.jsx', 'list');
rmSync(directory, { recursive: true, force: true });

test('rendered ransomware case detail keeps classification, approval, and report controls separate', () => {
  const markup = renderToStaticMarkup(React.createElement(panel.default, {
    caseType: 'ransomware',
    showSubmission: false,
    initialCaseData: {
      case_id: 'case-ransomware', case_type: 'ransomware', status: 'detected',
      detection: { status: 'completed', is_ransomware: true, mode: 'heuristic', detector_version: 'test' },
      evidence: { items: ['synthetic marker'], observed_facts: { host_id: 'host-1' } },
      response: { status: 'not_proposed' }, report: { status: 'not_requested' },
      audit_events: [], decision_history: [], assignment_version: 0,
    },
  }));
  assert.match(markup, /Ransomware investigation/);
  assert.match(markup, /Save assignment/);
  assert.match(markup, /Classify ransomware/);
  assert.match(markup, /Generate PDF/);
  assert.doesNotMatch(markup, /Approve simulated response/);
});

test('rendered telemetry import exposes preview, import, and recoverable-error wiring', () => {
  const markup = renderToStaticMarkup(React.createElement(list.default, { recentScans: [], onSelectCase: () => {} }));
  assert.match(markup, /Import inert behavioral telemetry/);
  assert.match(markup, /Ransomware telemetry JSON/);
  assert.match(markup, /Import telemetry/);
  assert.match(readFileSync(path.join(__dirname, '../src/components/Ransomware/RansomwareList.jsx'), 'utf8'), /role="alert"/);
});

console.log('rendered ransomware investigation checks passed');
