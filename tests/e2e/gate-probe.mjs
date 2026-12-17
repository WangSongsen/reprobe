// deploy.sh stages this adapter only for an explicitly enabled local E2E instance.
import { runProbe as probe } from '../octobus/rtsp-evidence/src/probe.js';
import { waitForGateRelease } from './gate-barrier.mjs';

export async function runProbe(input) {
  await waitForGateRelease(input.runId);
  return probe(input);
}
