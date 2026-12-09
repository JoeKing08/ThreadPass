/**
 * Hardware ceremony localhost server (docs/memory-hardware-ceremony-design.md §3.1, Q3 ruling).
 * The browser is the ONLY ceremony channel — the terminal is shared with the model, so a
 * terminal fallback would be fake ritual, worse than none. The page content (including the
 * decrypted memory plaintext) is injected directly into the HTML by this bank-side process —
 * never transits MCP or any model-reachable channel (A1 non-optional constraint).
 */
import http from 'node:http';
import crypto from 'node:crypto';
import type { MemoryBank } from './bank.js';
import { enrollHardwareCredential, loadHardwareCredentials } from './hwcert.js';

const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Memory hardware ceremony</title>
<style>body{font-family:system-ui;max-width:640px;margin:40px auto;padding:0 16px}
.mem{white-space:pre-wrap;border:1px solid #999;padding:16px;margin:16px 0;max-height:50vh;overflow-y:auto}
button{font-size:18px;padding:12px 24px}#status{margin-top:16px;color:#555}</style></head>
<body><h2>Hardware upgrade ceremony</h2>
<p>Memory <b id="mid"></b> — read the content below in full. Your touch confirms EXACTLY this content.</p>
<div class="mem" id="content"></div>
<button id="go">Touch security key / biometric to confirm</button>
<div id="status"></div>
<script>
const params = new URLSearchParams(location.search);
const token = params.get('token');
document.getElementById('mid').textContent = params.get('label') || '';
fetch('/ceremony/content?token='+token).then(r=>r.json()).then(d=>{
  document.getElementById('content').textContent = d.content;
  document.getElementById('mid').textContent = d.memory_id;
});
document.getElementById('go').onclick = async () => {
  const st = document.getElementById('status');
  try {
    const meta = await (await fetch('/ceremony/webauthn-params?token='+token)).json();
    const cred = await navigator.credentials.get({ publicKey: {
      challenge: Uint8Array.from(atob(meta.challenge.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0)),
      rpId: 'localhost',
      allowCredentials: meta.credential_ids.map(id => ({ type:'public-key', id: Uint8Array.from(atob(id.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0)) })),
      userVerification: 'preferred',
    }});
    const body = {
      credential_id: btoa(String.fromCharCode(...new Uint8Array(cred.rawId))).replace(/\\+/g,'-').replace(/\\//g,'_'),
      client_data_json_b64: btoa(String.fromCharCode(...new Uint8Array(cred.response.clientDataJSON))),
      authenticator_data_b64: btoa(String.fromCharCode(...new Uint8Array(cred.response.authenticatorData))),
      signature_b64: btoa(String.fromCharCode(...new Uint8Array(cred.response.signature))),
    };
    const res = await fetch('/ceremony/complete?token='+token, { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(body) });
    const out = await res.json();
    st.textContent = out.ok ? 'Ceremony complete — memory upgraded. You may close this page.' : ('FAILED: '+out.error);
  } catch (e) { st.textContent = 'Ceremony error: ' + e.message; }
};
</script></body></html>`;

const ENROLL_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Enroll hardware credential</title></head>
<body style="font-family:system-ui;max-width:640px;margin:40px auto"><h2>Enroll hardware credential</h2>
<button id="go" style="font-size:18px;padding:12px 24px">Create passkey / register security key</button><div id="status"></div>
<script>
const token = new URLSearchParams(location.search).get('token');
document.getElementById('go').onclick = async () => {
  const st = document.getElementById('status');
  try {
    const meta = await (await fetch('/enroll/params?token='+token)).json();
    const cred = await navigator.credentials.create({ publicKey: {
      challenge: Uint8Array.from(atob(meta.challenge.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0)),
      rp: { name: 'ThreadPass memory bank', id: 'localhost' },
      user: { id: new Uint8Array(16), name: 'operator', displayName: 'operator' },
      pubKeyCredParams: [{ type:'public-key', alg: -7 }],
      authenticatorSelection: { userVerification: 'preferred' },
    }});
    const spki = cred.response.getPublicKey();
    if (!spki) { st.textContent = 'authenticator did not return a public key — cannot enroll zero-CBOR'; return; }
    const body = {
      credential_id: btoa(String.fromCharCode(...new Uint8Array(cred.rawId))).replace(/\\+/g,'-').replace(/\\//g,'_'),
      public_key_spki_b64: btoa(String.fromCharCode(...new Uint8Array(spki))),
    };
    const res = await fetch('/enroll/complete?token='+token, { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify(body) });
    const out = await res.json();
    st.textContent = out.ok ? 'Credential enrolled. You may close this page.' : ('FAILED: '+out.error);
  } catch (e) { st.textContent = 'Enroll error: ' + e.message; }
};
</script></body></html>`;

/**
 * One-shot ceremony server: starts on an ephemeral localhost port, serves exactly one
 * ceremony or enrollment flow, calls back on completion. Serial enforcement lives in the
 * bank's ceremony state, not here. The process is zero-daemon shaped — caller closes it.
 */
export function startCeremonyServer(inputs: {
  bank: MemoryBank;
  homeDir: string;
  mode: 'upgrade' | 'enroll';
  memoryId?: string;
  onComplete: (result: { ok: boolean; error?: string }) => void;
}): { port: number; url: string; token: string; close: () => void } {
  const token = crypto.randomBytes(18).toString('base64url');
  let beginData: { nonce: string; issued_at: string; challenge: string; content: string } | null = null;
  if (inputs.mode === 'upgrade') {
    if (!inputs.memoryId) throw new Error('upgrade ceremony requires memoryId');
    beginData = inputs.bank.beginHardwareUpgrade(inputs.memoryId);
  }
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const send = (code: number, body: string, type = 'application/json') => {
      res.writeHead(code, { 'content-type': type });
      res.end(body);
    };
    const authed = url.searchParams.get('token') === token;
    if (!authed) return send(403, JSON.stringify({ error: 'bad token' }));
    const readBody = (cb: (d: string) => void) => {
      let d = '';
      req.on('data', (c) => (d += c));
      req.on('end', () => cb(d));
    };
    if (url.pathname === '/' || url.pathname === '/ceremony') {
      return send(200, inputs.mode === 'enroll' ? ENROLL_PAGE : PAGE, 'text/html');
    }
    if (url.pathname === '/ceremony/content' && beginData) {
      // content injected bank-side only — the model never touches this channel (A1)
      return send(200, JSON.stringify({ content: beginData.content, memory_id: inputs.memoryId }));
    }
    if (url.pathname === '/ceremony/webauthn-params' && beginData) {
      const creds = inputs.bank ? loadCredIds(inputs.homeDir) : [];
      return send(200, JSON.stringify({ challenge: beginData.challenge, credential_ids: creds }));
    }
    if (url.pathname === '/enroll/params') {
      return send(200, JSON.stringify({ challenge: token }));
    }
    if (url.pathname === '/enroll/complete' && req.method === 'POST') {
      return readBody((d) => {
        try {
          const body = JSON.parse(d) as { credential_id: string; public_key_spki_b64: string };
          enrollHardwareCredential(inputs.homeDir, {
            credential_id: body.credential_id,
            public_key_spki_b64: body.public_key_spki_b64,
          });
          inputs.onComplete({ ok: true });
          send(200, JSON.stringify({ ok: true }));
        } catch (err) {
          send(400, JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
        }
      });
    }
    if (url.pathname === '/ceremony/complete' && req.method === 'POST' && beginData) {
      return readBody((d) => {
        try {
          const body = JSON.parse(d) as {
            credential_id: string;
            client_data_json_b64: string;
            authenticator_data_b64: string;
            signature_b64: string;
          };
          inputs.bank.completeHardwareUpgrade(inputs.memoryId!, {
            schema_version: 1,
            ...body,
            nonce: beginData!.nonce,
            issued_at: beginData!.issued_at,
          });
          inputs.onComplete({ ok: true });
          send(200, JSON.stringify({ ok: true }));
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          inputs.onComplete({ ok: false, error: msg });
          send(400, JSON.stringify({ ok: false, error: msg }));
        }
      });
    }
    send(404, JSON.stringify({ error: 'not found' }));
  });
  server.listen(0, '127.0.0.1');
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  return {
    port,
    url: `http://localhost:${port}/?token=${token}`,
    token,
    close: () => server.close(),
  };
}

function loadCredIds(homeDir: string): string[] {
  try {
    return loadHardwareCredentials(homeDir).map((c) => c.credential_id);
  } catch {
    return [];
  }
}
