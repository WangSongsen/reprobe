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
for (const group of ["dependencies", "devDependencies"]) {
  assert.deepEqual(manifest[group], lock.packages[""][group]);
  for (const [name, version] of Object.entries(manifest[group])) {
    assert.match(version, /^\d+\.\d+\.\d+$/, name);
    assert.equal(lock.packages["node_modules/" + name].version, version, name);
  }
}
for (const [name, dep] of Object.entries(lock.packages)) {
  if (!name) continue;
  assert.match(dep.resolved, /^https:\/\/registry\.npmjs\.org\/[^?#]+\.tgz$/, name);
  assert.match(dep.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/, name);
}
const sdk = lock.packages["node_modules/@chaitin-ai/octobus-sdk"];
assert.equal(sdk.license, "LGPL-3.0-only");
assert.equal(sdk.integrity, "sha512-JKb6eAOh/8Sl0YpK8Gl9sYaKY5vbNl+CUmk6JlzHRY5gXdFqRwinTU59I/TV06gFfvdcyt6YuzZVMgueQfTIug==");
const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
assert.equal(sha256("package-lock.json"), "76de181090eba965508f25807772a3266cf1750b94b8a044c960990d0017a065");
const mod = JSON.parse(execFileSync("go", ["mod", "edit", "-json"]));
assert.equal(mod.Replace?.length ?? 0, 0, "unreviewed Go module replacement");
const sums = read("go.sum").split("\n");
for (const [name, version] of Object.entries({
  "connectrpc.com/connect": "v1.21.1",
  "google.golang.org/protobuf": "v1.36.12",
  "github.com/spf13/cobra": "v1.10.2",
  "github.com/santhosh-tekuri/jsonschema/v6": "v6.0.3",
})) {
  assert.equal(mod.Require.find((dep) => dep.Path === name)?.Version, version, name);
  assert.ok(sums.some((line) => line.startsWith(`${name} ${version} h1:`)), name);
}
