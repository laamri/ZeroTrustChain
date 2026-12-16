import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TARGETS, allowedTargets, diagnosticUrl, overall, validateStatus } from '../src/operations.js';
import { resolve } from '../src/nav.js';
const can = (role, operation) => role === 'org_admin' || (role === 'coordinator' && operation === 'getChainOperations');
test('operator routes and targets enforce roles before making requests', () => {
  assert.equal(allowedTargets('reader', can).length, 0);
  assert.equal(allowedTargets('contributor', can).length, 0);
  assert.equal(allowedTargets('org_admin', can).length, 3);
  assert.deepEqual(allowedTargets('coordinator', can).map((t) => t.id), ['blockchain']);
  assert.equal(resolve('#/exploitation', 'reader', can).state, 'forbidden');
});
test('trace URLs are local, validated and never accept a host/path from input', () => {
  assert.equal(diagnosticUrl(TARGETS[0]), '/api/v1/cti/operations/status');
  assert.equal(diagnosticUrl(TARGETS[0], 'https://attacker/'), null);
  assert.equal(diagnosticUrl({ prefix: 'https://attacker' }), null);
  const trace = '12345678-1234-4234-8234-123456789abc';
  assert.equal(diagnosticUrl(TARGETS[1], trace), `/api/v1/sharing/operations/traces/${trace}`);
});
test('a running process and a failed dependency never appear healthy', () => {
  assert.equal(overall({ status: 'up', dependencies: { misp: 'down' } }), 'degraded');
  assert.equal(overall({ status: 'up', dependencies: { misp: 'up' }, diagnostics_degraded: true }), 'degraded');
  assert.equal(overall(null), 'degraded');
  const data = { service: 'cti', status: 'up', dependencies: { misp: 'up' }, tasks: {},
    metrics: { requests: 1, errors: 0, inflight: 0, mean_ms: 0, max_ms: 0, uptime_seconds: 1 }, events: [] };
  assert.ok(validateStatus(TARGETS[0], data));
  assert.equal(validateStatus(TARGETS[0], { ...data, dependencies: {} }), false);
  assert.equal(overall({ ...data, index: { lag_blocks: 3, degraded: true } }), 'degraded');
  assert.equal(validateStatus(TARGETS[0], { ...data, tasks: null }), false);
});
