const { test } = require("node:test");
const assert = require("node:assert/strict");
const { buildSync } = require("esbuild");
const { renderToStaticMarkup } = require("react-dom/server");
const React = require("react");
const { mkdtempSync, rmSync } = require("node:fs");
const path = require("node:path");

const directory = mkdtempSync(path.join(__dirname, ".acds-guided-rendered-"));
const output = path.join(directory, "panel.cjs");
buildSync({ entryPoints: [path.join(__dirname, "../src/components/Phishing/PhishingGuidedDemoPanel.jsx")], outfile: output, bundle: true, platform: "node", format: "cjs", external: ["react"], define: { "import.meta.env": "{}" } });
const panel = require(output);
rmSync(directory, { recursive: true, force: true });

test("rendered guided demo exposes bounded controls and disabled assistant wording", () => {
  const markup = renderToStaticMarkup(React.createElement(panel.default, { onCaseSelected: () => {}, onCaseRefresh: () => {} }));
  assert.match(markup, /Start Demo/);
  assert.match(markup, /Assistant disabled/);
  assert.match(markup, /Guided phishing demo/);
});
