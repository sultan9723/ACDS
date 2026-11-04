const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const page = fs.readFileSync(path.join(__dirname, "../src/components/Ransomware/RansomwareList.jsx"), "utf8");
const details = fs.readFileSync(path.join(__dirname, "../src/components/Ransomware/ResponseActionsPanel.jsx"), "utf8");
const modulePage = fs.readFileSync(path.join(__dirname, "../src/pages/RansomwareModule.jsx"), "utf8");
const api = fs.readFileSync(path.join(__dirname, "../src/utils/api.js"), "utf8");

assert.match(page, /getRansomwareDemoScenarios/);
assert.match(page, /importRansomwareTelemetry/);
assert.match(page, /Import inert behavioral telemetry/);
assert.match(page, /telemetryText/);
assert.match(page, /getRansomwareDemoRuns/);
assert.match(page, /setScenarioId\(event\.target\.value\)/);
assert.match(page, /scenario\.scenario_id, scenario\.version/);
assert.match(page, /scenarioLoading/);
assert.match(page, /historyLoading/);
assert.match(page, /Scenario catalog unavailable/);
assert.match(page, /Previous investigations unavailable/);
assert.match(page, /disabled=\{running \|\| scenarioLoading \|\| !scenario\}/);
assert.match(page, /onSelectThreat\?\.\(nextRows\[0\]\)/);
assert.match(details, /setReport\(null\)/);
assert.match(details, /ransomware\/reports\/\$\{report\.report_id\}\/download/);
assert.match(modulePage, /useState\("history"\)/);
assert.match(modulePage, /Advanced three-layer diagnostics/);
assert.match(api, /ransomware\/demo\/scenarios/);
assert.match(api, /ransomware\/demo\/runs/);
assert.match(api, /ransomware\/investigations\/import/);

console.log("ransomware demo UI wiring checks passed");
