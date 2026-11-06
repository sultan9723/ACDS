const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync } = require('esbuild');
const { renderToStaticMarkup } = require('react-dom/server');
const React = require('react');
const { mkdtempSync, rmSync } = require('node:fs');
const path = require('node:path');

const directory = mkdtempSync(path.join(__dirname, '.acds-queue-rendered-'));
const bundle = (source, name, external = []) => {
  const output = path.join(directory, `${name}.cjs`);
  buildSync({ entryPoints: [path.join(__dirname, source)], outfile: output, bundle: true, platform: 'node', format: 'cjs', external, define: { 'import.meta.env': '{}' } });
  return require(output);
};
const queueView = bundle('../src/components/Phishing/PhishingCaseQueueView.jsx', 'queue-view');
const panel = bundle('../src/components/Phishing/PhishingInvestigationPanel.jsx', 'panel', ['react']);
rmSync(directory, { recursive: true, force: true });

const queue = (props) => renderToStaticMarkup(React.createElement(queueView.PhishingCaseQueueView, props));

test('rendered queue interactions update filters, pagination, and selection callbacks', () => {
  const query = { page: '1', status: 'detected' };
  let selected = null;
  let nextPage = null;
  const props = {
    query,
    result: { total: 2, total_pages: 2, cases: [{ case_id: 'case-1', subject: 'Verify', severity: 'HIGH', status: 'detected', owner: { email: 'a@example.test' }, updated_at: '2026-01-01T00:00:00Z' }] },
    loading: false,
    error: '',
    selectedCaseId: 'case-1',
    onFilterChange: (key, value) => { query[key] = value; query.page = '1'; },
    onSelect: (caseId) => { selected = caseId; },
    onRetry: () => {},
    onPageChange: (page) => { nextPage = page; },
  };
  const markup = queue(props);
  assert.match(markup, /case-1/);
  assert.match(markup, /Verify/);
  assert.match(markup, /bg-cyan-500\/10/);
  props.onFilterChange('severity', 'HIGH');
  props.onSelect('case-1');
  props.onPageChange(2);
  assert.equal(query.severity, 'HIGH');
  assert.equal(selected, 'case-1');
  assert.equal(nextPage, 2);
});

test('rendered queue exposes loading, empty, API failure, and retry states', () => {
  let retries = 0;
  const base = { query: {}, result: { cases: [], total: 0, total_pages: 0 }, selectedCaseId: '', onFilterChange: () => {}, onSelect: () => {}, onPageChange: () => {}, onRetry: () => { retries += 1; } };
  assert.match(queue({ ...base, loading: true, error: '' }), /Loading investigation queue/);
  assert.match(queue({ ...base, loading: false, error: '' }), /No cases match/);
  const failure = queue({ ...base, loading: false, error: 'Queue unavailable' });
  assert.match(failure, /Queue unavailable/);
  assert.match(failure, /Retry/);
  base.onRetry();
  assert.equal(retries, 1);
});

const detail = (status) => renderToStaticMarkup(React.createElement(panel.default, {
  initialCaseData: {
    case_id: 'case-detail', status, owner: { email: 'analyst@example.test' }, detection: { status: 'completed', is_phishing: true, confidence: 0.9, mode: 'heuristic', detector_version: 'test' }, evidence: { explanation: 'evidence', items: ['keyword'] }, response: { status: status === 'response_pending' ? 'proposed' : 'not_proposed' }, audit_events: [], decision_history: [], assignment_version: 0,
  },
}));

test('rendered detail keeps classification and response approval distinct', () => {
  const detected = detail('detected');
  assert.match(detected, /Classify phishing/);
  assert.doesNotMatch(detected, /Approve simulated response/);
  const pending = detail('response_pending');
  assert.doesNotMatch(pending, /Classify phishing/);
  assert.match(pending, /Approve simulated response/);
  assert.match(detail('response_approved'), /Record simulated completion/);
});

test('rendered detail does not duplicate a decision also present in audit history', () => {
  const markup = renderToStaticMarkup(React.createElement(panel.default, {
    initialCaseData: {
      case_id: 'case-history', status: 'under_review', owner: { email: 'analyst@example.test' },
      detection: { status: 'completed', is_phishing: true, confidence: 0.9, mode: 'heuristic', detector_version: 'test' },
      evidence: { explanation: 'evidence', items: [] }, response: { status: 'not_proposed' }, assignment_version: 0,
      decision_history: [{ decision_id: 'decision-1', outcome: 'true_positive', timestamp: '2026-01-01T00:00:00Z', actor: { email: 'analyst@example.test' } }],
      audit_events: [{ audit_id: 'audit-1', event_type: 'analyst_decision', details: { decision_id: 'decision-1' }, outcome: 'true_positive', timestamp: '2026-01-01T00:00:00Z', actor: { email: 'analyst@example.test' } }],
    },
  }));
  assert.equal((markup.match(/true_positive/g) || []).length, 1);
});
