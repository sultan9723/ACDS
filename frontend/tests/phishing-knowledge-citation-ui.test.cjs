const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');

const panel = readFileSync(path.join(__dirname, '../src/components/Phishing/PhishingInvestigationPanel.jsx'), 'utf8');

test('existing assistant panel distinguishes and renders approved runbook citations', () => {
  assert.match(panel, /Approved guidance:/);
  assert.match(panel, /knowledge_citations/);
  assert.match(panel, /citation\.runbook_id/);
  assert.match(panel, /citation\.version/);
});
