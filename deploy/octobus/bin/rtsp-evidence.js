#!/usr/bin/env node
// ---------------------------------------------------------------------------
// Runtime entry for the staged rtsp-evidence service package (design
// 2026-12-15 §5.2). OctoBus runs this as:
//
//   node bin/rtsp-evidence.js --runtime serve ...
//
// The daemon delivers the instance config and secret through the handler
// context; the SDK's runServiceMain wires the transport (gRPC / Connect).
//
// Wiring notes:
//   - createRtspEvidenceService (octobus/rtsp-evidence/src/service.ts) is a
//     pure factory: every I/O dependency is injected here.
//   - The single in-process probe gate is created ONCE at module scope, so
//     the "at most one active probe per process" invariant holds globally
//     for the long-running single-process instance (design §5.2: the gate is
//     meaningless across processes, which is exactly why v1 pins the
//     instance to one long-running process).
//   - Denied probes write a sanitized failure artifact (reason code, no
//     secrets); successful probes write one redacted NDJSON evidence line.
//     Token/receipt verification stays at the OctoBus gateway.
//   - ServiceError codes map to gRPC semantics: PERMISSION_DENIED ->
//     grpc PermissionDenied, RESOURCE_EXHAUSTED -> grpc ResourceExhausted.
// ---------------------------------------------------------------------------

import { randomUUID } from 'node:crypto';
import { resolve4, resolve6 } from 'node:dns/promises';
import { appendFileSync, mkdirSync } from 'node:fs';
import { connect } from 'node:net';
import path from 'node:path';

import {
  defineService,
  grpcError,
  grpcPermissionDeniedError,
  grpcStatus,
  runServiceMain,
} from '@chaitin-ai/octobus-sdk';

import { loadServiceConfig } from '../octobus/rtsp-evidence/src/config.js';
import { createProbeGate } from '../octobus/rtsp-evidence/src/concurrency.js';
import { runProbe } from '../octobus/rtsp-evidence/src/probe.js';
import {
  createRtspEvidenceService,
  ServiceError,
} from '../octobus/rtsp-evidence/src/service.js';

const METHOD_FULL = 'reprobe.v1.RTSPEvidenceService/RetestRTSPWeakCredential';

// Module-scope: one gate for the whole process (single-process instance).
const gate = createProbeGate();

// The policy pins the first resolution result set (rebinding defense); the
// entry resolves both families and lets pinAddress pick.
const resolveDns = async (host) => {
  const [v4, v6] = await Promise.allSettled([resolve4(host), resolve6(host)]);
  const addresses = [];
  if (v4.status === 'fulfilled') addresses.push(...v4.value);
  if (v6.status === 'fulfilled') addresses.push(...v6.value);
  return addresses;
};

// Fire-and-forget reachability classification (policy step 7): dial the
// pinned IP exactly once so the kernel classifies the route before the
// probe's own transport takes over. The policy ignores the return value.
const dial = (pinnedIp, _host, port) => {
  const socket = connect({ host: pinnedIp, port });
  // Bound the socket lifetime: a blackhole that drops SYNs leaves the dial
  // half-open until the OS TCP timeout (minutes), and this fire-and-forget
  // classification would otherwise keep every such socket alive that long.
  // On timeout the socket is destroyed; on connect it is destroyed
  // immediately (classification done — the kernel has classified the route).
  socket.setTimeout(3000, () => socket.destroy());
  socket.on('error', () => { /* classification only */ });
  socket.once('connect', () => socket.destroy());
  return socket;
};

const appendNdjson = (workdir, name) => (line) => {
  const dir = workdir && workdir.length > 0 ? workdir : '.';
  mkdirSync(dir, { recursive: true });
  // The service hands structured artifacts to the writer; serialize them so
  // appendFileSync never receives a raw object (Node throws the "data
  // argument" TypeError, which the daemon surfaces as an opaque 500).
  const text = typeof line === 'string' ? line : JSON.stringify(line);
  appendFileSync(path.join(dir, name), text + '\n', { encoding: 'utf8' });
};

const toGrpcError = (err) => {
  if (err instanceof ServiceError) {
    if (err.code === 'PERMISSION_DENIED') {
      return grpcPermissionDeniedError(err.message);
    }
    if (err.code === 'RESOURCE_EXHAUSTED') {
      return grpcError(grpcStatus.RESOURCE_EXHAUSTED, err.message);
    }
  }
  return err;
};

const service = defineService({
  handlers: {
    [METHOD_FULL]: async (ctx) => {
      // Strict loaders reject unknown fields at every level; an invalid
      // config/secret fails the instance instead of running with defaults.
      const config = loadServiceConfig(ctx.config ?? {}, ctx.secret ?? {});
      const evidence = createRtspEvidenceService({
        config,
        gate,
        resolveDns,
        dial,
        probe: runProbe,
        writeFailureArtifact: appendNdjson(ctx.workdir, 'failures.jsonl'),
        writeEvidenceLog: appendNdjson(ctx.workdir, 'evidence.jsonl'),
        generateEvidenceId: () => `ev-${randomUUID()}`,
        generateAuditEventId: () => `ae-${randomUUID()}`,
        generateFailureId: () => `fl-${randomUUID()}`,
      });
      try {
        return await evidence.retestRTSPWeakCredential(ctx.request);
      } catch (err) {
        throw toGrpcError(err);
      }
    },
  },
});

runServiceMain(service);
