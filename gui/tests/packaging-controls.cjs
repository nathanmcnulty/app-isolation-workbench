const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");

test("named new-authoring has no DOM, IPC implementation, registration or permission", () => {
  const html = fs.readFileSync(require.resolve("../ui/index.html"), "utf8");
  const script = fs.readFileSync(require.resolve("../ui/app.js"), "utf8");
  const main = fs.readFileSync(require.resolve("../src/main.rs"), "utf8");
  const manifest = fs.readFileSync(require.resolve("../build.rs"), "utf8");
  const capability = require("../capabilities/administrator.json");
  assert.deepEqual(capability.windows, ["main"]);
  for (const command of ["analyze_package", "create_package", "prepare_workflow"]) {
    assert.doesNotMatch(main, new RegExp("\\b" + command + "\\b"));
    assert.ok(!manifest.includes('"' + command + '"'));
    assert.ok(!capability.permissions.includes("allow-" + command.replaceAll("_", "-")));
    assert.ok(!script.includes('"' + command + '"'));
  }
  for (const id of ["legacy-workflows-title", "packageProduct", "packageInstaller", "analyzePackage", "createPackage", "validatePackage", "chooseInstaller", "chooseDocument", "pairedGuestWindows", "prepare"]) {
    assert.ok(!html.includes('id="' + id + '"'), id);
  }
  assert.doesNotMatch(html, /name="workflowKind"/);
  for (const kind of ["bambu-installer", "msix", "document"]) {
    assert.ok(!main.includes('"' + kind + '" => builder'), kind);
  }
});

test("generic review/approval/Start and named historical reading, export and recovery remain registered", () => {
  const main = fs.readFileSync(require.resolve("../src/main.rs"), "utf8");
  const manifest = fs.readFileSync(require.resolve("../build.rs"), "utf8");
  const capability = require("../capabilities/administrator.json");
  for (const command of [
    "prepare_application_assessment", "prepare_portable_operator_session", "prepare_new_msi",
    "prepare_exe_install_capture", "review_portable_msix", "build_portable_msix",
    "submit_approval", "start_approved_workflow", "cancel_pending", "cancel_application_assessment",
    "load_retained_report", "export_document", "open_results", "export_results", "recover_msix_worker",
    "cancel_paired_workflow", "recover_paired_workflow"
  ]) {
    assert.match(main, new RegExp("\\b" + command + "(?:,|\\s*\\])"));
    assert.ok(manifest.includes('"' + command + '"'));
    assert.ok(capability.permissions.includes("allow-" + command.replaceAll("_", "-")));
  }
  for (const route of ["assessment", "interactive", "bambu", "msix", "paired", "sevenzip"]) {
    assert.ok(fs.readFileSync(require.resolve("../ui/index.html"),"utf8").includes('value="' + route + '"'), route);
  }
});

test("all active desktop picker kinds are accepted by the real Rust chooser", () => {
  const main = fs.readFileSync(require.resolve("../src/main.rs"), "utf8");
  const app = fs.readFileSync(require.resolve("../ui/app.js"), "utf8");
  const replay = fs.readFileSync(require.resolve("../ui/replay-review.js"), "utf8");
  const chooser = main.slice(main.indexOf("async fn choose_input("), main.indexOf("async fn export_portable_replay("));
  const supported = [...chooser.matchAll(/^\s*((?:"[a-z-]+"(?:\s*\|\s*)?)+)\s*=> builder/gm)]
    .flatMap(match => [...match[1].matchAll(/"([a-z-]+)"/g)].map(item => item[1]));
  // Include literal calls and the kinds carried by picker tuples/defaults in both UI modules.
  const requested = ["installer", "assessment-project", "assessment-settings", "assessment-exe",
    "assessment-input", "assessment-agent", "msix-cli", "msix-file", "msix-receipts",
    "msix-test-result", "msix-output", "evidence", "workspace", "package-output", "destination"];
  assert.deepEqual(supported.sort(), requested.sort(), "UI and native selection contracts must match");
  for (const kind of requested) assert.ok((app + replay).includes('"' + kind + '"'), kind);
  assert.match(app, /\["pickNewMsi",\s*"newMsiFile",\s*"installer",\s*"source"\]/);
  assert.match(app, /\["chooseExportInstaller",\s*"msiExportInstaller",\s*"installer"\]/);
  assert.match(chooser, /"installer" => builder\s*\.add_filter\("MSI installer", &\["msi"\]\)\s*\.blocking_pick_file\(\)/);
});
