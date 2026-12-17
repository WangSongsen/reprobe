import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

assert.equal(process.env.OCTOBUS_ADMIN_TOKEN, undefined);
assert.equal(process.env.OCTOBUS_BOOTSTRAP_ADMIN_TOKEN, undefined);

const method = 'reprobereview.v1.EvidenceReviewService/Review';
const endpoint = `http://${process.env.REPROBE_REVIEW_ADDR}/capsets/evidence-review/connect/evidence-review/${method}`;
const token = (await readFile(process.env.REPROBE_REVIEW_TOKEN_FILE, 'utf8')).trim();
const catalog = JSON.parse(await readFile(process.env.REPROBE_REVIEW_CATALOG_FILE, 'utf8'));
assert.deepEqual(catalog.connect_rpc.map((entry) => entry.method_full_name), [method]);
assert.equal(catalog.grpc?.length ?? 0, 0);
assert.equal(catalog.mcp?.length ?? 0, 0);
console.log('ok: Connect catalog contains exactly the Review method');

async function call(request, authenticated = true) {
  const headers = { 'Content-Type': 'application/json' };
  if (authenticated) headers.Authorization = `Bearer ${token}`;
  const response = await fetch(endpoint, {
    method: 'POST', headers, body: JSON.stringify(request),
    redirect: 'error', signal: AbortSignal.timeout(10000),
  });
  return { status: response.status, body: await response.json() };
}

async function expectError(request, status, code, message, authenticated = true) {
  const actual = await call(request, authenticated);
  assert.equal(actual.status, status);
  assert.equal(actual.body.code, code);
  if (message) assert.equal(actual.body.message, message);
  assert.ok(Object.keys(actual.body).every((key) => ['code', 'message', 'details'].includes(key)));
  assert.equal(actual.body.details?.length ?? 0, 0);
}

const request = { runId: 'review-01', evidenceId: 'bundle-01' };
if (process.argv[2] === 'tampered') {
  await expectError(request, 400, 'failed_precondition', 'FIXTURE_INTEGRITY');
  console.log('ok: changed fixture bytes rejected with no result');
} else {
  await expectError(request, 401, 'unauthenticated', undefined, false);
  console.log('ok: missing authentication rejected with no result');

  assert.deepEqual(await call(request), {
    status: 200,
    body: {
      ...request,
      evidenceRunId: 'run-01',
      verdict: 'confirmed',
      reasonCode: 'HISTORICAL_ACCEPTED_CONTROL_REJECTED',
      evidenceRefs: ['ev-a', 'ev-h', 'ev-n'],
      ruleIds: ['RTSP-AUTH-002'],
      knowledgeVersion: '1.0.0',
      synthetic: true,
    },
  });
  console.log('ok: authenticated review returned the exact typed synthetic result');

  await expectError({ ...request, runId: '../review' }, 400, 'invalid_argument', 'INVALID_REQUEST');
  await expectError({ ...request, runId: 'review\n' }, 400, 'invalid_argument', 'INVALID_REQUEST');
  await expectError({ ...request, evidenceId: 'bundle-02' }, 400, 'invalid_argument', 'INVALID_REQUEST');
  await expectError({ ...request, fixtureDir: '/unused' }, 400, 'invalid_argument');
  console.log('ok: malformed run IDs, unknown bundle and extra fields rejected with no result');
}
