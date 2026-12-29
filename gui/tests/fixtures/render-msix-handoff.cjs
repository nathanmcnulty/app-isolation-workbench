const fs = require("node:fs");
const { command } = require("../../ui/portable-msix-handoff.js");
const request = JSON.parse(fs.readFileSync(0, "utf8").replace(/^\uFEFF/, ""));
process.stdout.write(command(request.review, request.inputs));
