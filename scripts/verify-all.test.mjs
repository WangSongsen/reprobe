import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "vitest";

test("complete acceptance status distinguishes local failure from pending acceptance", async () => {
  const { summarize } = await import("./verify-all.mjs");
  const passed = [{ id: "domain", status: "pass", exitCode: 0 }];
  const unresolved = { id: "image-references", status: "blocked", exitCode: 1 };
  const reviewed = { id: "image-references", status: "pass", exitCode: 0 };
  assert.equal(summarize(passed, unresolved).localStatus, "pass");
  assert.equal(summarize(passed, unresolved).exitCode, 2);
  assert.equal(summarize(passed, reviewed).acceptanceStatus, "blocked");
  assert.equal(summarize(passed, reviewed).exitCode, 2);
  assert.equal(summarize(passed, { ...unresolved, status: "fail" }).exitCode, 1);
  assert.equal(summarize([{ id: "domain", status: "fail", exitCode: null }], unresolved).exitCode, 1);
});

test("only an audit rejection for unresolved references is blocked", async () => {
  const { classifyImageAudit } = await import("./verify-all.mjs");
  const unresolved = 'deploy/lab/compose.yaml:services.rtsp.image: unverified image reference "local:test"\n';
  assert.equal(classifyImageAudit({ status: 0, stderr: "" }), "pass");
  assert.equal(classifyImageAudit({ status: 1, stderr: unresolved }), "blocked");
  assert.equal(classifyImageAudit({ status: 1, stderr: unresolved + "Error: malformed YAML\n" }), "fail");
  assert.equal(classifyImageAudit({ status: null, stderr: unresolved }), "fail");
});

test("missing Node reports a failed bootstrap as JSON", () => {
  const result = spawnSync("/bin/bash", ["scripts/verify-all.sh"], {
    env: { ...process.env, PATH: "/nonexistent" },
    encoding: "utf8",
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Node/);
  assert.equal(JSON.parse(result.stdout).exitCode, 1);
});

test("public trace lists the approved requirements exactly once", async () => {
  const { validateTrace } = await import("./verify-all.mjs");
  const trace = readFileSync(new URL("../docs/requirements.md", import.meta.url), "utf8");
  assert.equal(validateTrace(trace).size, 64);
  const row = trace.match(/^\| FR-001 \|.*$/m)[0];
  assert.throws(() => validateTrace(trace + "\n" + row), /duplicate.*FR-001/);
  assert.throws(() => validateTrace(trace.replace(row, "")), /missing.*FR-001/);
  assert.throws(() => validateTrace(trace.replace(row, row.replace("FR-001", "FR-900"))), /unknown.*FR-900/);
  assert.throws(() => validateTrace(trace.replace(row, row.replace("unverified", "verified"))), /status.*FR-001/);
});

test("negative requirements retain evidence or an explicit gap and cloud remains deferred", async () => {
  const { validateTrace } = await import("./verify-all.mjs");
  const trace = readFileSync(new URL("../docs/requirements.md", import.meta.url), "utf8");
  const rows = validateTrace(trace);
  for (const id of ["NEG-001", "NEG-002", "NEG-003", "NEG-004", "NEG-005", "NEG-006"]) {
    assert.ok(["local evidence", "unverified"].includes(rows.get(id).status), id);
    assert.throws(() => validateTrace(trace.replace(new RegExp(`^\\| ${id} \\|.*$`, "m"), "")), new RegExp(id));
  }
  for (const id of ["DEP-001", "DEP-002", "DEP-003", "DEP-004"]) {
    assert.equal(rows.get(id).status, "deferred");
    const altered = trace.replace(`| ${id} | deferred |`, `| ${id} | unverified |`);
    assert.throws(() => validateTrace(altered), new RegExp(id));
  }
});
