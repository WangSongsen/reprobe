#!/usr/bin/env node

import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { defineService, grpcError, grpcStatus, runServiceMain } from '@chaitin-ai/octobus-sdk';

const worker = fileURLToPath(new URL('./reprobe-review', import.meta.url));
const fixtureDir = fileURLToPath(new URL('../fixtures/', import.meta.url));
const exec = promisify(execFile);

const runIDPattern = /^[a-z0-9][a-z0-9-]{0,63}(?![\s\S])/;
const fixtureErrors = new Set(['FIXTURE_UNREADABLE', 'FIXTURE_INTEGRITY', 'FIXTURE_INVALID']);

const service = defineService({
  handlers: {
    'reprobereview.v1.EvidenceReviewService/Review': async ({ request }) => {
      const { runId, evidenceId } = request;
      if (typeof runId !== 'string' || !runIDPattern.test(runId) || evidenceId !== 'bundle-01') {
        throw grpcError(grpcStatus.INVALID_ARGUMENT, 'INVALID_REQUEST');
      }

      try {
        const { stdout } = await exec(worker, [
          '--fixture-dir', fixtureDir, '--run-id', runId, '--evidence-id', evidenceId,
        ], {
          encoding: 'utf8',
          env: {},
          timeout: 3000,
          maxBuffer: 16 * 1024,
          killSignal: 'SIGKILL',
        });
        return JSON.parse(stdout);
      } catch (error) {
        const code = error.stderr?.trim();
        if (error.code === 3 && fixtureErrors.has(code)) {
          throw grpcError(grpcStatus.FAILED_PRECONDITION, code);
        }
        throw grpcError(grpcStatus.INTERNAL, 'REVIEW_FAILED');
      }
    },
  },
});

runServiceMain(service);
