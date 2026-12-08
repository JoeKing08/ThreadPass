import fs from 'node:fs';
import path from 'node:path';

/**
 * Architecture isolation check — comment-aware, not raw-text.
 *
 * The original scan matched raw file text, so a comment merely *mentioning* the Node
 * fs API in prose was itself a violation (it really happened, commit 55a9d7f). A full
 * TypeScript AST is unavailable here (typescript@7 is the native compiler without the
 * JS language-service API), so this checker strips comments with a small lexical
 * scanner that understands strings and template literals. String *contents* are
 * intentionally preserved, because inert string literals carrying application
 * vocabulary are part of what the ban covers.
 *
 * Regex literals are the one irreducible lexer ambiguity (slash vs division); the
 * scanner uses the standard previous-token heuristic. A pathological regex could in
 * theory hide a comment start — documented limitation, not a silent one.
 */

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

const BACKSLASH = String.fromCharCode(92);

function stripComments(text) {
  let out = '';
  let i = 0;
  let prevToken = '';
  const regexStarters = new Set(['return', 'typeof', 'case', 'in', 'of', 'new', 'delete', 'void', 'instanceof', 'do', 'else', 'yield', 'await']);

  function slashStartsRegex() {
    if (prevToken === '' ) return true;
    if (prevToken === 'str' || prevToken === 'regex') return false;
    const lastChar = prevToken[prevToken.length - 1];
    if (/[A-Za-z0-9_$]/.test(lastChar)) {
      return regexStarters.has(prevToken);
    }
    if (lastChar === ')' || lastChar === ']' || lastChar === '}') return false;
    return true;
  }

  function wordChar(ch) {
    return /[A-Za-z0-9_$]/.test(ch);
  }

  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];

    // line comment — '//' is always a comment regardless of lexer position:
    // no valid regex literal begins with an empty-pattern '//'
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    // block comment
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n'; // preserve line numbers
        i++;
      }
      i += 2;
      continue;
    }
    // strings
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += ch;
      i++;
      while (i < text.length && text[i] !== quote) {
        if (text[i] === BACKSLASH) {
          out += text[i] + (text[i + 1] ?? '');
          i += 2;
          continue;
        }
        out += text[i];
        i++;
      }
      out += text[i] ?? '';
      i++;
      prevToken = 'str';
      continue;
    }
    // template literal — copy wholesale; nested ${} expressions may contain
    // comments but mis-nesting risk is accepted (documented lexer limit)
    if (ch === '`') {
      out += ch;
      i++;
      while (i < text.length) {
        const c = text[i];
        if (c === BACKSLASH) {
          out += c + (text[i + 1] ?? '');
          i += 2;
          continue;
        }
        out += c;
        i++;
        if (c === '`') break;
      }
      prevToken = 'str';
      continue;
    }
    // regex literal — copy wholesale so its contents cannot be misread as comments
    if (ch === '/' && next !== '/' && next !== '*' && slashStartsRegex()) {
      out += ch;
      i++;
      let inClass = false;
      while (i < text.length) {
        const c = text[i];
        if (c === BACKSLASH) {
          out += c + (text[i + 1] ?? '');
          i += 2;
          continue;
        }
        out += c;
        i++;
        if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) break;
        else if (c === '\n') break; // unterminated — bail conservatively
      }
      prevToken = 'regex';
      continue;
    }

    out += ch;
    if (!/\s/.test(ch)) {
      if (wordChar(ch)) {
        prevToken = wordChar(prevToken[prevToken.length - 1] ?? '') ? prevToken + ch : ch;
      } else {
        prevToken = ch;
      }
    }
    i++;
  }
  return out;
}

function importSpecifiers(text) {
  const out = [];
  const re = /(?:import|export)\s+(?:[^'";]+?\s+from\s+)?['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|require\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const match of text.matchAll(re)) out.push(match[1] ?? match[2] ?? match[3]);
  return out.filter(Boolean);
}

function fail(message) {
  throw new Error(`Architecture isolation violation: ${message}`);
}

const FORBIDDEN_INFRA_IMPORTS = new Set(['node:fs', 'node:sqlite', 'node:http', 'fs', 'sqlite', 'http']);

for (const file of walk(coreDir)) {
  const relFile = path.relative(root, file);
  const text = stripComments(fs.readFileSync(file, 'utf8'));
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
      fail(`${relFile} references application vocabulary '${term}' (Pure Core must stay business-agnostic)`);
    }
  }
  for (const spec of importSpecifiers(text)) {
    if (FORBIDDEN_INFRA_IMPORTS.has(spec)) {
      fail(`${relFile} imports forbidden Node infrastructure '${spec}'`);
    }
    if (!spec.startsWith('.')) {
      if (spec.includes('/apps/') || spec.includes('/profile/')) fail(`${relFile} imports upper layer ${spec}`);
      continue;
    }
    const resolved = path.resolve(path.dirname(file), spec);
    if (!isInside(coreDir, resolved)) {
      fail(`${relFile} escapes Pure Core via ${spec}`);
    }
  }
}

for (const file of walk(profileDir)) {
  const relFile = path.relative(root, file);
  const text = stripComments(fs.readFileSync(file, 'utf8'));
  for (const term of [
    'human_authority', 'unverified_import', 'untrusted_peer', 'untrusted_observation',
    'untrusted_unknown', 'accept_import', 'authorize_instruction',
    'unmanaged_external', 'foreign_canonical', 'task_brief', 'expected_artifacts',
    'target_workspace_id', 'continuity_level',
  ]) {
    if (text.includes(term)) {
      fail(`${relFile} references application vocabulary '${term}' (deployment profiles must stay business-agnostic)`);
    }
  }
  for (const spec of importSpecifiers(text)) {
    if (spec.includes('/apps/') || spec.includes('apps/threadpass')) {
      fail(`${relFile} imports application layer ${spec}`);
    }
    if (spec.startsWith('.')) {
      const resolved = path.resolve(path.dirname(file), spec);
      if (isInside(appsDir, resolved)) {
        fail(`${relFile} imports application layer via ${spec}`);
      }
    }
  }
}

console.log('Architecture isolation check passed.');
