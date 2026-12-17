import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseDocument } from "yaml";

// Accept only reviewed platform manifests. Index digests and arbitrary hex
// strings cannot establish which executable image was selected (ADR 0002).
const ubuntu = "docker.io/arm64v8/ubuntu@sha256:477286735e8d748f06cd3ed2891148bf5cdd1cd1651f1ec6931b79b5d308c056";
const upstream = new Set([
  ubuntu,
  "docker.io/library/python@sha256:0c62af2243181e03e0725d7e69b09e5509fdf843d7d84d88b53b4617945ab02a",
  "docker.io/arm64v8/alpine@sha256:b5ac4df5e99669dffdfe70f57cf3002dc86c84de66424814811c8c035428ed4a",
]);

const composeFile = "deploy/lab/compose.yaml";
const declarations = {
  "deploy/lab/rebuild-mediamtx.sh": [
    ["BASE_IMAGE", /^BASE_IMAGE[ \t]*=/, /^BASE_IMAGE="([^"\s$]+)"(?:[ \t]+#.*)?[ \t]*$/],
    ["FROM", /^[ \t]*FROM\b/i, /^[ \t]*FROM[ \t]+([^\s$]+)[ \t]*$/i],
  ],
  "deploy/lab/verify-rtsp.sh": [
    ["RUNNER", /^RUNNER[ \t]*=/, /^RUNNER="([^"\s$]+)"(?:[ \t]+#.*)?[ \t]*$/],
  ],
  "tests/e2e/packet_assertions.sh": [
    ["RUNNER", /^RUNNER[ \t]*=/, /^RUNNER="([^"\s$]+)"(?:[ \t]+#.*)?[ \t]*$/],
  ],
  "tests/e2e/lab_test.go": [
    ["labRunnerImage", /^\s*labRunnerImage\s*=/, /^\s*labRunnerImage\s*=\s*"([^"\s$]+)"\s*$/],
  ],
  "tests/e2e/lab_driver.ts": [
    ["documented runner", /^\/\/\s+--entrypoint \/opt\/node24\/bin\/node\b/, /^\/\/\s+--entrypoint \/opt\/node24\/bin\/node\s+([^\s$]+)\s+\\\s*$/],
  ],
};

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function checkReference(location, ref, verified) {
  const valid = typeof ref === "string" && ref.length > 0;
  if (!valid) return [`${location}: malformed image reference (expected a nonempty string)`];
  if (verified.has(ref)) return [];
  return [`${location}: unverified image reference ${JSON.stringify(ref)}`];
}

export function checkCompose(file, source) {
  let config;
  try {
    const document = parseDocument(source, { merge: true });
    const issue = document.errors[0] ?? document.warnings[0];
    if (issue) return [`${file}: malformed YAML: ${issue.message}`];
    config = document.toJS({ maxAliasCount: 50 });
  } catch (error) {
    return [`${file}: malformed YAML: ${error.message}`];
  }

  if (!isRecord(config) || !isRecord(config.services) || !Object.keys(config.services).length) {
    return [`${file}:services: malformed Compose configuration (expected a nonempty service mapping)`];
  }

  const diagnostics = [];
  if (Object.hasOwn(config, "include")) {
    diagnostics.push(`${file}:include: unsupported indirect Compose configuration`);
  }
  for (const [name, service] of Object.entries(config.services)) {
    const location = `${file}:services.${name}`;
    if (!isRecord(service)) {
      diagnostics.push(`${location}: malformed service (expected a mapping)`);
      continue;
    }
    for (const key of ["build", "extends"]) {
      if (Object.hasOwn(service, key)) {
        diagnostics.push(`${location}.${key}: unsupported indirect image declaration`);
      }
    }
    diagnostics.push(...checkReference(`${location}.image`, service.image, upstream));
  }
  return diagnostics;
}

const verifiedRunner = new Set([ubuntu]);

export function checkDeclaration(file, source) {
  const lines = source.split(/\r?\n/);
  return declarations[file].flatMap(([name, candidate, literal]) => {
    const matches = lines
      .map((line, index) => ({ line, number: index + 1 }))
      .filter(({ line }) => candidate.test(line));
    if (matches.length !== 1) {
      return [`${file}:${name}: malformed declaration (expected one declaration, found ${matches.length})`];
    }
    const { line, number } = matches[0];
    const location = `${file}:${number}:${name}`;
    const match = line.match(literal);
    if (!match) return [`${location}: malformed declaration (expected a literal image reference)`];
    return checkReference(location, match[1], verifiedRunner);
  });
}

function runAudit() {
  const files = [[composeFile, checkCompose], ...Object.keys(declarations).map((file) => [file, checkDeclaration])];
  const diagnostics = files.flatMap(([file, check]) => {
    try {
      return check(file, readFileSync(new URL(`../${file}`, import.meta.url), "utf8"));
    } catch (error) {
      return [`${file}: ${error.message}`];
    }
  });

  for (const diagnostic of diagnostics) console.error(diagnostic);
  console.log("Scope: deploy/lab/compose.yaml service images and the named lab base and runner declarations (including the documented TypeScript command).");
  console.log("Offline only. Shell and source text are inspected at those declaration sites. Runtime image selection and local image contents require separate verification.");
  if (diagnostics.length) process.exitCode = 1;
  else console.log("PASS: reviewed digest references at all audited locations");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  runAudit();
}
