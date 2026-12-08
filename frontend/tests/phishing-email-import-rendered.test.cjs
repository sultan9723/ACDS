const { test } = require("node:test");
const assert = require("node:assert/strict");
const { buildSync } = require("esbuild");
const { renderToStaticMarkup } = require("react-dom/server");
const React = require("react");
const { mkdtempSync, rmSync } = require("node:fs");
const path = require("node:path");

const directory = mkdtempSync(path.join(__dirname, ".acds-import-rendered-"));
const output = path.join(directory, "panel.cjs");
buildSync({ entryPoints: [path.join(__dirname, "../src/components/Phishing/EmailBatchImportPanel.jsx")], outfile: output, bundle: true, platform: "node", format: "cjs", external: ["react"], define: { "import.meta.env": "{}" } });
const panel = require(output);
rmSync(directory, { recursive: true, force: true });

const valid = { schema_version: "1.0", import_id: "rendered-1", source: "customer-json", records: [{ source_record_id: "mail-1", event_time: "2026-01-01T00:00:00Z", content: "text" }] };

test("rendered import preview shows valid counts and safe text-only guidance", () => {
  const markup = renderToStaticMarkup(React.createElement(panel.default, { initialText: JSON.stringify(valid), onCaseSelected: () => {} }));
  assert.match(markup, /Valid records:/);
  assert.match(markup, />1<\/strong>/);
  assert.match(markup, /Metadata and text only/);
  assert.match(markup, /Import batch/);
});

test("import preview parser exposes malformed records without marking them safe", () => {
  const parsed = panel.parseEmailImportPreview(JSON.stringify({ ...valid, records: [{ source_record_id: "bad", event_time: "not-time", content: "" }] }));
  assert.equal(parsed.validCount, 0);
  assert.equal(parsed.invalidCount, 1);
  assert.equal(panel.parseEmailImportPreview("{").error, "Import must be valid JSON.");
});

test("rendered import recovery keeps interrupted records visible and exposes explicit resume", () => {
  const markup = renderToStaticMarkup(React.createElement(panel.default, {
    initialResult: { import_id: "interrupted-1", status: "processing", recovery_available: true, summary: { completed: 1, duplicate: 0, conflict: 0, failed: 0 }, records: [{ source_record_id: "mail-2", outcome: "interrupted" }] },
    onCaseSelected: () => {},
  }));
  assert.match(markup, /processing/);
  assert.match(markup, /interrupted-1/);
  assert.match(markup, /Resume interrupted import/);
  assert.match(markup, /Failed: 0 \(not safe\)/);
});
