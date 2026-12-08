const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');

const panel = readFileSync(path.join(__dirname, '../src/components/Phishing/PhishingInvestigationPanel.jsx'), 'utf8');
const api = readFileSync(path.join(__dirname, '../src/utils/api.js'), 'utf8');

test('assistant panel exposes start, status, cancellation, explicit failure, and trace controls', () => {
  assert.match(panel, /Start assistant review/);
  assert.match(panel, /Cancel/);
  assert.match(panel, /Reload assistant run/);
  assert.match(panel, /Assistant limitation/);
  assert.match(panel, /Technical trace/);
  assert.match(panel, /cannot classify, approve, execute/);
});

test('assistant requests use the selected case and dedicated authenticated routes', () => {
  assert.match(api, /startPhishingInvestigationAssistant/);
  assert.match(api, /`\/threats\/investigations\/\$\{encodeURIComponent\(caseId\)\}\/assistant\/runs`/);
  assert.match(api, /fetchPhishingInvestigationAssistant/);
  assert.match(api, /cancelPhishingInvestigationAssistant/);
});
