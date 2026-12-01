import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { sha256Hex } from '../src/core/canonical.js';
import { bundledHostAdapters } from '../src/apps/threadpass/shell/host-adapters.js';
import { routeHostCapabilities, validateHostDescriptor, type HostDescriptor } from '../src/apps/threadpass/shell/host-descriptor.js';
import { probeHost, routeHostWithProbe } from '../src/apps/threadpass/shell/host-probe.js';

const cliPath = path.resolve(process.cwd(), 'dist', 'src', 'apps', 'threadpass', 'shell', 'cli.js');

function tmp(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-host-${label}-`));
}

function adapterFor(product: string, homeDir: string) {
  const found = bundledHostAdapters(homeDir).find((a) => a.descriptor.identity.product === product);
  assert.ok(found, `bundled adapter for ${product}`);
  return found;
}

test('all bundled host adapters pass schema validation', () => {
  for (const adapter of bundledHostAdapters()) {
    const parsed = validateHostDescriptor(adapter.descriptor);
    assert.equal(parsed.valid, true, `${adapter.descriptor.descriptor_id}: ${parsed.valid ? '' : parsed.reasons.join(',')}`);
    assert.equal(adapter.descriptor.target_capabilities.native_write, undefined, 'JSONL hosts must not declare native write');
    assert.equal(adapter.descriptor.metadata.source, 'bundled_adapter');
  }
});

test('probe enables passive harvest only when binary verifies and roots are contained', () => {
  const home = tmp('home');
  try {
    const adapter = adapterFor('claude-code', home);
    fs.mkdirSync(adapter.transcript_roots[0], { recursive: true });
    const report = routeHostWithProbe(adapter.descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: (bin) => (bin === 'claude' ? 'claude 1.2.3' : null),
    });
    assert.equal(report.descriptor_valid, true);
    assert.equal(report.probe?.binary_found, true);
    assert.equal(report.decision.source_route, 'passive_harvest');
    assert.equal(report.decision.target_route, 'manual_prompt', 'no native write or attachment declared');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('missing binary fails closed to manual paste', () => {
  const home = tmp('home');
  try {
    const adapter = adapterFor('codex', home);
    fs.mkdirSync(adapter.transcript_roots[0], { recursive: true });
    const report = routeHostWithProbe(adapter.descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => null,
    });
    assert.equal(report.probe?.binary_found, false);
    assert.equal(report.decision.source_route, 'manual_paste');
    assert.equal(report.decision.target_route, 'manual_prompt');
    assert.ok(report.decision.reasons.some((r) => r.includes('fingerprint')));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('symlink escape of a transcript root is containment-rejected', () => {
  const home = tmp('home');
  const outside = tmp('outside');
  try {
    const adapter = adapterFor('grok', home);
    const rootLink = adapter.transcript_roots[0];
    fs.mkdirSync(path.dirname(rootLink), { recursive: true });
    fs.symlinkSync(outside, rootLink, 'dir');
    const report = probeHost(adapter.descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'grok 0.1',
    });
    assert.equal(report.probe.paths_contained, false);
    assert.ok(report.details.some((d) => d.includes('outside allowed bases')));
    const routed = routeHostWithProbe(adapter.descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'grok 0.1',
    });
    assert.equal(routed.decision.source_route, 'manual_paste');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('declared version fingerprint must match the probed binary output hash', () => {
  const home = tmp('home');
  try {
    const adapter = adapterFor('gemini-cli', home);
    fs.mkdirSync(adapter.transcript_roots[0], { recursive: true });
    const descriptor: HostDescriptor = JSON.parse(JSON.stringify(adapter.descriptor));
    descriptor.identity.version_fingerprint_sha256 = sha256Hex('gemini 9.9.9');
    const mismatch = routeHostWithProbe(descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'gemini 1.0.0',
    });
    assert.equal(mismatch.probe?.probe.version_fingerprint_matches, false);
    assert.equal(mismatch.decision.source_route, 'manual_paste');
    const match = routeHostWithProbe(descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'gemini 9.9.9',
    });
    assert.equal(match.probe?.probe.version_fingerprint_matches, true);
    assert.equal(match.decision.source_route, 'passive_harvest');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('file_lock probe detects host lock files and unknown lock kinds stay unverifiable', () => {
  const home = tmp('home');
  try {
    const adapter = adapterFor('claude-code', home);
    const root = adapter.transcript_roots[0];
    fs.mkdirSync(root, { recursive: true });
    const descriptor: HostDescriptor = JSON.parse(JSON.stringify(adapter.descriptor));
    descriptor.isolation_lock_profile.host_lock_kind = 'file_lock';
    descriptor.isolation_lock_profile.safe_while_host_running = false;
    const clearProbe = probeHost(descriptor, {
      transcript_roots: [root],
      binary_name: 'claude',
      allowed_bases: [home],
      exec_version: () => 'claude 1.0.0',
    });
    assert.equal(clearProbe.probe.lock_clear, true);
    fs.writeFileSync(path.join(root, 'session.lock'), 'locked');
    const lockedProbe = probeHost(descriptor, {
      transcript_roots: [root],
      binary_name: 'claude',
      allowed_bases: [home],
      exec_version: () => 'claude 1.0.0',
    });
    assert.equal(lockedProbe.probe.lock_clear, false);
    const unknownLock: HostDescriptor = JSON.parse(JSON.stringify(descriptor));
    unknownLock.isolation_lock_profile.host_lock_kind = 'unknown';
    const unknownProbe = probeHost(unknownLock, {
      transcript_roots: [root],
      binary_name: 'claude',
      allowed_bases: [home],
      exec_version: () => 'claude 1.0.0',
    });
    assert.equal(unknownProbe.probe.lock_clear, undefined);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('stale probes are rejected by the routing layer', () => {
  const home = tmp('home');
  try {
    const adapter = adapterFor('claude-code', home);
    fs.mkdirSync(adapter.transcript_roots[0], { recursive: true });
    const report = routeHostWithProbe(adapter.descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'claude 1.2.3',
    });
    assert.ok(report.probe);
    const staleProbe = { ...report.probe.probe, probe_age_ms: 10 * 60 * 1000 };
    const staleDecision = routeHostCapabilities(adapter.descriptor, staleProbe);
    assert.equal(staleDecision.source_route, 'manual_paste');
    assert.ok(staleDecision.reasons.some((r) => r.includes('stale')));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('model_report descriptors never auto-enable enhanced routes even with a perfect probe', () => {
  const home = tmp('home');
  try {
    const adapter = adapterFor('claude-code', home);
    fs.mkdirSync(adapter.transcript_roots[0], { recursive: true });
    const descriptor: HostDescriptor = JSON.parse(JSON.stringify(adapter.descriptor));
    descriptor.metadata.source = 'model_report';
    const report = routeHostWithProbe(descriptor, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'claude 1.2.3',
    });
    assert.equal(report.decision.source_route, 'manual_paste');
    assert.ok(report.decision.reasons.some((r) => r.includes('model_report')));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('thp host list and route CLI smoke', () => {
  const list = spawnSync('node', [cliPath, 'host', 'list'], { encoding: 'utf8' });
  assert.equal(list.status, 0, list.stderr);
  const parsed = JSON.parse(list.stdout);
  assert.ok(Array.isArray(parsed));
  assert.ok(parsed.length >= 4);
  assert.ok(parsed.every((entry: { validation: string }) => entry.validation === 'valid'));
  const route = spawnSync('node', [cliPath, 'host', 'route', '--product', 'claude-code'], { encoding: 'utf8' });
  assert.equal(route.status, 0, route.stderr);
  const report = JSON.parse(route.stdout);
  assert.equal(report[0].product, 'claude-code');
  assert.ok(['manual_paste', 'passive_harvest'].includes(report[0].decision.source_route));
});

test('host extension descriptors validate fail-closed and cross-check conservatively', async () => {
  const { validateHostExtensionDescriptor, crossCheckExtensionConsistency, evaluateExtensionRoute } = await import('../src/apps/threadpass/shell/host-extension.js');
  const home = tmp('home');
  try {
    const adapter = adapterFor('claude-code', home);
    fs.mkdirSync(adapter.transcript_roots[0], { recursive: true });

    // Bundled extension validates and is consistent with its host descriptor.
    const extParsed = validateHostExtensionDescriptor(adapter.extension);
    assert.equal(extParsed.valid, true, extParsed.valid ? '' : extParsed.reasons.join(','));
    assert.deepEqual(crossCheckExtensionConsistency(adapter.descriptor, adapter.extension), []);

    // Full route with passing probe opens harvest but never native write (extension declares 'none').
    const report = evaluateExtensionRoute(adapter.descriptor, adapter.extension, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'claude 1.2.3',
    });
    assert.equal(report.harvest_allowed, true);
    assert.equal(report.native_write_allowed, false);

    // Inconsistent lock kind closes the harvest path even with a perfect probe.
    const badExt = JSON.parse(JSON.stringify(adapter.extension));
    badExt.lock_profile.kind = 'file_lock';
    const inconsistent = evaluateExtensionRoute(adapter.descriptor, badExt, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'claude 1.2.3',
    });
    assert.equal(inconsistent.harvest_allowed, false);
    assert.ok(inconsistent.consistency_reasons.some((r) => r.includes('lock kind mismatch')));

    // An extension cannot widen native write beyond what the host descriptor declares.
    const wideningExt = JSON.parse(JSON.stringify(adapter.extension));
    wideningExt.target_capabilities = ['native_resume_write'];
    const widening = evaluateExtensionRoute(adapter.descriptor, wideningExt, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'claude 1.2.3',
    });
    assert.equal(widening.native_write_allowed, false);
    assert.ok(widening.consistency_reasons.some((r) => r.includes('does not support native write')));

    // Malformed extension descriptors are rejected without crashing routing.
    const malformed = validateHostExtensionDescriptor({ descriptor_version: 'threadpass.hostext.1' });
    assert.equal(malformed.valid, false);
    const malformedRoute = evaluateExtensionRoute(adapter.descriptor, { garbage: true }, {
      transcript_roots: adapter.transcript_roots,
      binary_name: adapter.binary_name,
      allowed_bases: [home],
      exec_version: () => 'claude 1.2.3',
    });
    assert.equal(malformedRoute.harvest_allowed, false);
    assert.equal(malformedRoute.extension_valid, false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
