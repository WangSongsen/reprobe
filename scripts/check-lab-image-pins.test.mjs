import assert from "node:assert/strict";
import { test } from "vitest";
import { checkCompose, checkDeclaration } from "./check-lab-image-pins.mjs";

const ubuntu = "docker.io/arm64v8/ubuntu@sha256:477286735e8d748f06cd3ed2891148bf5cdd1cd1651f1ec6931b79b5d308c056";
const compose = "deploy/lab/compose.yaml";
const image = (ref) => `services:\n  demo:\n    image: ${ref}\n`;

test("compares the full reviewed repository and digest exactly", () => {
  assert.deepEqual(checkCompose(compose, image(ubuntu)), []);
  for (const ref of [ubuntu.replace("arm64v8", "library"), ubuntu.slice(0, -1) + "0", "ubuntu:22.04", "${IMAGE}"]) {
    assert.match(checkCompose(compose, image(ref))[0], /deploy\/lab\/compose\.yaml:services\.demo\.image: unverified image reference/);
  }
});

test("rejects malformed YAML and invalid service image declarations", () => {
  for (const source of ["services: [", "services: []", "services: {demo: null}", image("[ubuntu]"), image(""), image(ubuntu) + "    image: duplicate\n"]) {
    assert.match(checkCompose(compose, source)[0], /deploy\/lab\/compose\.yaml.*malformed/);
  }
});

test("checks merged service images and rejects indirect configuration", () => {
  assert.deepEqual(checkCompose(compose, `x-base: &base {image: "${ubuntu}"}\nservices: {demo: {<<: *base}}\n`), []);
  assert.match(checkCompose(compose, "include: another.yaml\n" + image(ubuntu))[0], /include/);
  assert.match(checkCompose(compose, "services: {demo: {extends: remote}}")[0], /extends/);
});

test("rejects the unverified local tag even with pull disabled", () => {
  const source = "services: {mtx-backend: {image: 'reprobe-lab/mediamtx:1.22.1-pinned', pull_policy: never}}";
  assert.match(checkCompose(compose, source)[0], /services\.mtx-backend\.image: unverified/);
});

test("checks a single literal runner declaration and fails closed otherwise", () => {
  const file = "tests/e2e/packet_assertions.sh";
  assert.deepEqual(checkDeclaration(file, `RUNNER="${ubuntu}" # runner\n`), []);
  assert.match(checkDeclaration(file, '\nRUNNER="ubuntu:22.04"')[0], /packet_assertions\.sh:2:RUNNER: unverified/);
  for (const source of ["", "RUNNER=$IMAGE", `RUNNER="${ubuntu}"\nRUNNER="${ubuntu}"`]) {
    assert.match(checkDeclaration(file, source)[0], /RUNNER: malformed/);
  }
});

test("requires whitespace before a shell assignment comment", () => {
  const runner = "tests/e2e/packet_assertions.sh";
  assert.deepEqual(checkDeclaration(runner, `RUNNER="${ubuntu}" #comment\n`), []);
  assert.match(checkDeclaration(runner, `RUNNER="${ubuntu}"#suffix\n`)[0], /RUNNER: malformed/);

  const rebuild = "deploy/lab/rebuild-mediamtx.sh";
  assert.deepEqual(checkDeclaration(rebuild, `BASE_IMAGE="${ubuntu}" #comment\nFROM ${ubuntu}\n`), []);
  assert.match(checkDeclaration(rebuild, `BASE_IMAGE="${ubuntu}"#suffix\nFROM ${ubuntu}\n`)[0], /BASE_IMAGE: malformed/);
});

test("rejects unknown YAML tags, undefined aliases, and recursive image values", () => {
  for (const source of [image("!unknown ubuntu"), image("*missing"), image("&recursive [*recursive]")]) {
    assert.match(checkCompose(compose, source)[0], /malformed/);
  }
});

test("recognizes the Go declaration without treating usages as declarations", () => {
  const file = "tests/e2e/lab_test.go";
  const source = `  labRunnerImage = "${ubuntu}"\n  labRunnerImage, labDriverRemote,\n`;
  assert.deepEqual(checkDeclaration(file, source), []);
});
