import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const read = (path) => readFileSync(path, "utf8");
const manifest = JSON.parse(read("package.json"));
const lock = JSON.parse(read("package-lock.json"));
assert.equal(lock.lockfileVersion, 3);
assert.equal(manifest.private, true);
assert.deepEqual(manifest.engines, { node: "24.14.0", npm: "11.12.1" });
assert.equal(manifest.packageManager, "npm@11.12.1");
assert.deepEqual(manifest.workspaces, ["octobus/rtsp-evidence"]);
assert.deepEqual(lock.packages[""].workspaces, ["octobus/rtsp-evidence"]);
const rootDependencies = {
  "dependencies": {
    "@bufbuild/protobuf": "2.17.0",
    "@chaitin-ai/octobus-sdk": "0.6.2"
  },
  "devDependencies": {
    "@bufbuild/protoc-gen-es": "2.17.0",
    "@chaitin-ai/octobus": "0.11.0",
    "@types/node": "24.10.1",
    "typescript": "6.0.3",
    "vitest": "5.1.2"
  }
};
for (const group of ["optionalDependencies", "peerDependencies", "bundledDependencies", "bundleDependencies"]) {
  assert.equal(manifest[group], undefined, `unexpected root ${group}`);
}
for (const [group, expected] of Object.entries(rootDependencies)) {
  assert.deepEqual(manifest[group], expected, `unexpected root ${group}`);
  assert.deepEqual(manifest[group], lock.packages[""][group]);
  for (const [name, version] of Object.entries(manifest[group])) {
    assert.match(version, /^\d+\.\d+\.\d+$/, name);
    assert.equal(lock.packages["node_modules/" + name].version, version, name);
  }
}
for (const [name, dep] of Object.entries(lock.packages)) {
  if (!name) continue;
  if (dep.link === true) {
    // workspace link entry: resolves to a local workspace path, no tarball integrity
    assert.equal(dep.resolved, "octobus/rtsp-evidence", `unexpected workspace link ${name}`);
    continue;
  }
  if (!name.startsWith("node_modules/")) {
    // workspace package entry, keyed by its relative path (no resolved/integrity)
    assert.equal(name, "octobus/rtsp-evidence", `unexpected workspace package ${name}`);
    continue;
  }
  assert.match(dep.resolved, /^https:\/\/registry\.npmjs\.org\/[^?#]+\.tgz$/, name);
  assert.match(dep.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/, name);
}
const rtspEvidence = lock.packages["octobus/rtsp-evidence"];
assert.equal(rtspEvidence.name, "octobus-rtsp-evidence");
assert.equal(rtspEvidence.version, "0.1.0");
assert.deepEqual(rtspEvidence.engines, { node: ">=24" });
const sdk = lock.packages["node_modules/@chaitin-ai/octobus-sdk"];
assert.equal(sdk.license, "LGPL-3.0-only");
assert.equal(sdk.integrity, "sha512-JKb6eAOh/8Sl0YpK8Gl9sYaKY5vbNl+CUmk6JlzHRY5gXdFqRwinTU59I/TV06gFfvdcyt6YuzZVMgueQfTIug==");
const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
assert.equal(sha256("package-lock.json"), "ff80855e8ddb0a00431390889593a74a44c6f7813d0b53c3b79de5e480defab6");
// Freeze the complete graph before calling Go, including unused modules,
// tool paths and any directives that could redirect code generation.
assert.equal(sha256("go.mod"), "c20177f5b254f0df182ed0064cc4a7ea53b5152fad9f6efd9935b1b371e32a1f", "go.mod integrity mismatch");
assert.equal(sha256("go.sum"), "c3da4b5266b788001b3321139d03e2853fbe73f59d4c861f936b445a02b4abe4", "go.sum integrity mismatch");
const mod = JSON.parse(execFileSync("go", ["mod", "edit", "-json"]));
assert.equal(mod.Module.Path, "github.com/WangSongsen/reprobe");
assert.equal(mod.Go, "1.26.12");
assert.equal(mod.Replace?.length ?? 0, 0, "unreviewed Go module replacement");
assert.deepEqual(mod.Tool.map((tool) => tool.Path), [
  "connectrpc.com/connect/v2/cmd/protoc-gen-connect-go",
  "google.golang.org/protobuf/cmd/protoc-gen-go",
]);
assert.deepEqual(Object.fromEntries(mod.Require.map(({ Path, Version }) => [Path, Version])), {
  "connectrpc.com/connect/v2": "v2.0.1",
  "github.com/inconshreveable/mousetrap": "v1.1.0",
  "github.com/santhosh-tekuri/jsonschema/v6": "v6.0.3",
  "github.com/spf13/cobra": "v1.10.2",
  "github.com/spf13/pflag": "v1.0.9",
  "golang.org/x/text": "v0.14.0",
  "google.golang.org/protobuf": "v1.36.12",
});
