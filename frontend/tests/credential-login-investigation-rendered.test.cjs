const { test } = require("node:test");
const assert = require("node:assert/strict");
const { buildSync } = require("esbuild");
const { renderToStaticMarkup } = require("react-dom/server");
const React = require("react");
const { mkdtempSync, rmSync } = require("node:fs");
const path = require("node:path");

const directory = mkdtempSync(path.join(__dirname, ".acds-credential-rendered-"));
const output = path.join(directory, "investigation.cjs");
buildSync({ entryPoints: [path.join(__dirname, "../src/components/CredentialStuffing/CredentialLoginInvestigation.jsx")], outfile: output, bundle: true, platform: "node", format: "cjs", external: ["react"], define: { "import.meta.env": "{}" } });
const panel = require(output);
rmSync(directory, { recursive: true, force: true });

test("rendered credential import exposes safe contract and investigation controls", () => {
  const markup = renderToStaticMarkup(React.createElement(panel.default, { initialCase: { case_id: "case-credential", status: "response_pending", assignment_version: 0, detection: { mode: "fallback_rule_based" }, evidence: { items: ["failed attempts"], observed_facts: {} }, response: { status: "proposed" }, report: { status: "not_requested" } } }));
  assert.match(markup, /Customer login-event investigation/);
  assert.match(markup, /passwords, tokens, and secrets are rejected/);
  assert.match(markup, /Import login batch/);
  assert.match(markup, /Record classification/);
  assert.match(markup, /Approve simulated response/);
  assert.match(markup, /Execute simulated response/);
  assert.match(markup, /Generate matching PDF/);
});
