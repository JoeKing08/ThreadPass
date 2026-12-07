import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const coreDir = path.join(root, 'src', 'core');
const profileDir = path.join(root, 'src', 'profile');
const appsDir = path.join(root, 'src', 'apps');

function* walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(full);
    else if (entry.isFile() && entry.name.endsWith('.ts')) yield full;
  }
}

function isInside(parent, child) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function importSpecifiers(text) {
  const out = [];
  const re = /(?:import|export)\s+(?:[^'";]+?\s+from\s+)?['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const match of text.matchAll(re)) out.push(match[1] ?? match[2]);
  return out.filter(Boolean);
}

function fail(message) {
  throw new Error(`Architecture isolation violation: ${message}`);
}

for (const file of walk(coreDir)) {
  const text = fs.readFileSync(file, 'utf8');
  if (/(?:node:(?:fs|sqlite|http))/.test(text)) {
    fail(`${path.relative(root, file)} imports forbidden Node infrastructure`);
  }
  // Semantic purity: Pure Core must not reference application-layer vocabulary,
  // even as inert string literals. These belong to the application shell.
  for (const term of [
    'human_authority', 'unverified_import', 'untrusted_peer', 'untrusted_observation',
    'untrusted_unknown', 'accept_import', 'authorize_instruction',
    'unmanaged_external', 'foreign_canonical', 'task_brief', 'expected_artifacts',
    'target_workspace_id', 'continuity_level',
    'reconciliation_record', 'adopted_source_manifest', 'baton_handoff',
    'human_confirmed', 'pack_envelope_id', 'webauthn', 'threadpass',
  ]) {
    if (text.toLowerCase().includes(term)) {
      fail(`${path.relative(root, file)} references application vocabulary '${term}' (Pure Core must stay business-agnostic)`);
    }
  }
  for (const spec of importSpecifiers(text)) {
    if (!spec.startsWith('.')) {
      if (spec.includes('/apps/') || spec.includes('/profile/')) fail(`${file} imports upper layer ${spec}`);
      continue;
    }
    const resolved = path.resolve(path.dirname(file), spec);
    if (!isInside(coreDir, resolved)) {
      fail(`${path.relative(root, file)} escapes Pure Core via ${spec}`);
    }
  }
}

for (const file of walk(profileDir)) {
  const text = fs.readFileSync(file, 'utf8');
  for (const term of [
    'human_authority', 'unverified_import', 'untrusted_peer', 'untrusted_observation',
    'untrusted_unknown', 'accept_import', 'authorize_instruction',
    'unmanaged_external', 'foreign_canonical', 'task_brief', 'expected_artifacts',
    'target_workspace_id', 'continuity_level',
  ]) {
    if (text.includes(term)) {
      fail(`${path.relative(root, file)} references application vocabulary '${term}' (deployment profiles must stay business-agnostic)`);
    }
  }
  for (const spec of importSpecifiers(text)) {
    if (spec.includes('/apps/') || spec.includes('apps/threadpass')) {
      fail(`${path.relative(root, file)} imports application layer ${spec}`);
    }
    if (spec.startsWith('.')) {
      const resolved = path.resolve(path.dirname(file), spec);
      if (isInside(appsDir, resolved)) {
        fail(`${path.relative(root, file)} imports application layer via ${spec}`);
      }
    }
  }
}

console.log('Architecture isolation check passed.');
