const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const page = fs.readFileSync(path.join(__dirname, "../src/pages/CredentialStuffingModule.jsx"), "utf8");
const api = fs.readFileSync(path.join(__dirname, "../src/utils/api.js"), "utf8");

assert.match(page, /Demo scenario/);
assert.match(page, /Changing this selector affects the next run only/);
assert.match(page, /No analysis run yet/);
assert.match(page, /Rule-based \(model unavailable\)/);
assert.match(page, /selectedScenario\.version/);
assert.match(page, /Rule risk score/);
assert.match(page, /No alerts were created/);
assert.match(page, /Selected investigation/);
assert.match(page, /Analyst review/);
assert.match(page, /Download matching PDF/);
assert.match(page, /role="alert"/);
assert.match(page, /Recommendation only/);
assert.match(page, /getCredentialStuffingDemoRun/);
assert.match(page, /downloadCredentialStuffingReport/);
assert.match(api, /credential-stuffing\/demo\/scenarios/);
assert.match(api, /credential-stuffing\/demo\/runs/);
assert.match(api, /responseType: "blob"/);

console.log("credential stuffing demo UI wiring checks passed");
