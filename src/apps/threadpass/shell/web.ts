import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { canonicalJson, newHighEntropyToken, sha256Hex } from '../../../core/canonical.js';
import { loadTrustedDeviceKeys } from '../../../profile/local-offline/crypto-keys.js';
import { splitRootList } from './locate.js';
import { bundledHostAdapters } from './host-adapters.js';
import { routeHostWithProbe } from './host-probe.js';
import { validateHostDescriptor } from './host-descriptor.js';
import { evaluateExtensionRoute } from './host-extension.js';
import { runProfileMigrationDrill } from './migration-drill.js';
import type { ThreadPassService } from './service.js';
import { serializeShellError } from './service.js';
import { canonicalDispatchBriefText } from './operation-auth.js';
import { renderOperationAuthorization } from './operation-auth.js';
import { normalizeConfirmationText, reconcileAuthorizationContent } from './trust.js';

export interface WebShellOptions {
  service: ThreadPassService;
  initialProjectId?: string;
  initialThreadId?: string;
  idleTimeoutMs?: number;
  host?: string;
  /** Local one-time confirmation challenge mode (legacy_test kept as a compatibility alias). */
  confirmationMode?: 'local_challenge' | 'legacy_test';
}

export interface WebShellHandle {
  url: string;
  port: number;
  token: string;
  close: () => Promise<void>;
}

export interface WebBriefRowValues {
  taskBrief: string;
  workspaceDir?: string;
  workerStreamId?: string;
  permissionBoundary?: string;
  permissionBoundaryEmpty?: boolean;
  expectedArtifacts?: string;
  grantId?: string;
  sessionBeacon?: string;
  accountScope?: string;
  transcriptFilePath?: string;
  machineHostname?: string;
  machineFingerprint?: string;
  cloudProvider?: string;
  remoteUri?: string;
  hostSessionId?: string;
  uploadedTranscriptText?: string;
  uploadedTranscriptFilename?: string;
  transcriptNote?: string;
}

/** Browser-injected pure parser for dynamic out-brief rows; keep it free of imports/closures. */
export function briefsFromRowValues(rows: readonly WebBriefRowValues[]): Array<{
  taskBrief: string;
  workspaceDir?: string;
  workerStreamId?: string;
  grantId?: string;
  permissionBoundary?: string[];
  expectedArtifacts?: string[];
  sessionBeacon?: string;
  accountScope?: string;
  transcriptFilePath?: string;
  machineHostname?: string;
  machineFingerprint?: string;
  cloudProvider?: string;
  remoteUri?: string;
  hostSessionId?: string;
  uploadedTranscriptText?: string;
  uploadedTranscriptFilename?: string;
  transcriptNote?: string;
}> {
  const briefs: Array<{
    taskBrief: string;
    workspaceDir?: string;
    workerStreamId?: string;
    grantId?: string;
    permissionBoundary?: string[];
    expectedArtifacts?: string[];
    sessionBeacon?: string;
    accountScope?: string;
    transcriptFilePath?: string;
    machineHostname?: string;
    machineFingerprint?: string;
    cloudProvider?: string;
    remoteUri?: string;
    hostSessionId?: string;
    uploadedTranscriptText?: string;
    uploadedTranscriptFilename?: string;
    transcriptNote?: string;
  }> = [];
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    const text = String(row.taskBrief || '').trim();
    const ws = String(row.workspaceDir || '').trim();
    const pb = String(row.permissionBoundary || '').trim();
    const ea = String(row.expectedArtifacts || '').trim();
    const gr = String(row.grantId || '').trim();
    const wsid = String(row.workerStreamId || '').trim();
    const beacon = String(row.sessionBeacon || '').trim();
    const account = String(row.accountScope || '').trim();
    const transcriptFilePath = String(row.transcriptFilePath || '').trim();
    const machineHostname = String(row.machineHostname || '').trim();
    const machineFingerprint = String(row.machineFingerprint || '').trim();
    const cloudProvider = String(row.cloudProvider || '').trim();
    const remoteUri = String(row.remoteUri || '').trim();
    const hostSessionId = String(row.hostSessionId || '').trim();
    const uploadedTranscriptTextRaw = String(row.uploadedTranscriptText || '');
    const uploadedTranscriptText = uploadedTranscriptTextRaw.trim() ? uploadedTranscriptTextRaw : '';
    const uploadedTranscriptFilename = String(row.uploadedTranscriptFilename || '').trim();
    const transcriptNote = String(row.transcriptNote || '').trim();
    if (!text) {
      if (ws || pb || ea || gr || wsid || beacon || account || transcriptFilePath || machineHostname || machineFingerprint || cloudProvider || remoteUri || hostSessionId || uploadedTranscriptText || uploadedTranscriptFilename || transcriptNote) {
        throw new Error(`第 ${i + 1} 份任务书缺少任务内容，但其工作区/权限边界/预期产物/grant/worker/session/account/host/upload metadata 已填写；补全任务内容或删除该行，避免被静默降级为其他形状`);
      }
      continue;
    }
    const splitList = (raw: string, label: string): string[] | undefined => {
      if (!raw) return undefined;
      const items = raw.split(',').map((x) => x.trim()).filter(Boolean);
      if (items.length === 0) throw new Error(`第 ${i + 1} 份任务书的${label}只有分隔符，没有有效条目`);
      return items;
    };
    const brief: {
      taskBrief: string;
      workspaceDir?: string;
      workerStreamId?: string;
      grantId?: string;
      permissionBoundary?: string[];
      expectedArtifacts?: string[];
      sessionBeacon?: string;
      accountScope?: string;
      transcriptFilePath?: string;
      machineHostname?: string;
      machineFingerprint?: string;
      cloudProvider?: string;
      remoteUri?: string;
      hostSessionId?: string;
      uploadedTranscriptText?: string;
      uploadedTranscriptFilename?: string;
      transcriptNote?: string;
    } = { taskBrief: text };
    if (ws) brief.workspaceDir = ws;
    if (wsid) brief.workerStreamId = wsid;
    const permissionBoundary = splitList(pb, '权限边界');
    if (row.permissionBoundaryEmpty === true) {
      if (permissionBoundary) {
        throw new Error(`第 ${i + 1} 份任务书同时填写了权限边界条目并勾选零权限边界，二者互斥；零权限意味着显式空集合，不是默认边界`);
      }
      brief.permissionBoundary = [];
    } else if (permissionBoundary) brief.permissionBoundary = permissionBoundary;
    const expectedArtifacts = splitList(ea, '预期产物');
    if (expectedArtifacts) brief.expectedArtifacts = expectedArtifacts;
    if (gr) brief.grantId = gr;
    if (beacon) brief.sessionBeacon = beacon;
    if (account) brief.accountScope = account;
    if (transcriptFilePath) brief.transcriptFilePath = transcriptFilePath;
    if (machineHostname) brief.machineHostname = machineHostname;
    if (machineFingerprint) brief.machineFingerprint = machineFingerprint;
    if (cloudProvider) brief.cloudProvider = cloudProvider;
    if (remoteUri) brief.remoteUri = remoteUri;
    if (hostSessionId) brief.hostSessionId = hostSessionId;
    if (uploadedTranscriptText) brief.uploadedTranscriptText = uploadedTranscriptText;
    if (uploadedTranscriptFilename) brief.uploadedTranscriptFilename = uploadedTranscriptFilename;
    if (transcriptNote) brief.transcriptNote = transcriptNote;
    briefs.push(brief);
  }
  return briefs;
}

function readJsonBody(req: http.IncomingMessage, maxBytes = 4 * 1024 * 1024): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw) as Record<string, unknown>);
      } catch {
        reject(new Error('Invalid JSON request body'));
      }
    });
    req.on('error', reject);
  });
}

function reqBodyStr(body: Record<string, unknown>, key: string): string {
  const val = body[key];
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Missing required field: ${key}`);
  }
  return val.trim();
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function renderHtmlPage(
  token: string,
  initialProjectId: string,
  initialThreadId: string,
): string {
  const safeScriptJson = (v: string) => JSON.stringify(v).replace(/</g, '\\u003c');
  const safeToken = safeScriptJson(token);
  const safeProj = safeScriptJson(initialProjectId);
  const safeThr = safeScriptJson(initialThreadId);
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>ThreadPass Web Shell (thp web)</title>
<style>
  :root {
    --bg: #131314; --surface: #1e1f20; --surface-2: #282a2c; --surface-3: #333537;
    --fg: #e3e3e3; --muted: #9aa0a6; --acc: #a8c7fa; --acc-on: #062e6f; --acc-soft: rgba(168,199,250,.14);
    --ok: #81c995; --warn: #fdd663; --err: #f28b82;
    --outline: #3c4043; --outline-subtle: rgba(255,255,255,.07);
    --shadow: 0 1px 2px rgba(0,0,0,.45), 0 2px 8px rgba(0,0,0,.28);
    --shadow-raised: 0 4px 12px rgba(0,0,0,.45), 0 1px 3px rgba(0,0,0,.4);
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: 'Google Sans', 'Roboto', system-ui, -apple-system, 'Segoe UI', sans-serif; background: var(--bg); color: var(--fg); line-height: 1.55; -webkit-font-smoothing: antialiased; }
  header { display: flex; justify-content: space-between; align-items: center; padding: 12px 24px; background: rgba(30,31,32,.9); backdrop-filter: blur(12px); border-bottom: 1px solid var(--outline-subtle); position: sticky; top: 0; z-index: 10; }
  header strong { font-size: 18px; font-weight: 500; letter-spacing: .15px; }
  .badge { font-size: 11px; padding: 4px 11px; border-radius: 999px; background: var(--acc-soft); color: var(--acc); font-weight: 500; margin-left: 8px; vertical-align: middle; }
  main { max-width: 1320px; margin: 22px auto 40px; padding: 0 22px; }
  .layout { display: flex; gap: 22px; align-items: flex-start; }
  .sidebar { width: 272px; flex-shrink: 0; display: flex; flex-direction: column; gap: 14px; position: sticky; top: 74px; max-height: calc(100vh - 94px); overflow-y: auto; }
  .maincol { flex: 1; min-width: 0; display: grid; gap: 18px; }
  .bar, .card { background: var(--surface); border: 1px solid var(--outline-subtle); border-radius: 16px; padding: 18px 20px; box-shadow: var(--shadow); }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  label { font-size: 12px; color: var(--muted); display: block; margin-bottom: 5px; font-weight: 500; letter-spacing: .1px; }
  input[type=text], input[type=number], select, textarea { width: 100%; background: var(--surface-2); color: var(--fg); border: 1px solid var(--outline); border-radius: 10px; padding: 9px 12px; font-family: 'Roboto Mono', ui-monospace, monospace; font-size: 13px; transition: border-color .15s, box-shadow .15s, background .15s; }
  select { font-family: inherit; cursor: pointer; }
  input[type=text]:hover, input[type=number]:hover, select:hover, textarea:hover { border-color: #5f6368; }
  input[type=text]:focus, input[type=number]:focus, select:focus, textarea:focus { outline: none; border-color: var(--acc); box-shadow: 0 0 0 3px rgba(168,199,250,.22); background: #2d2f31; }
  input[type=checkbox] { accent-color: var(--acc); width: 16px; height: 16px; cursor: pointer; }
  input[type=file] { font-size: 12px; color: var(--muted); }
  textarea { min-height: 112px; resize: vertical; line-height: 1.5; }
  textarea.drag-over { border-color: var(--acc); background: var(--surface-3); }
  button { background: var(--acc); color: var(--acc-on); border: none; border-radius: 999px; padding: 9px 18px; font-weight: 600; font-size: 13px; cursor: pointer; font-family: inherit; transition: box-shadow .15s, filter .15s, background .15s; }
  button:hover { filter: brightness(1.06); box-shadow: var(--shadow-raised); }
  button:active { transform: translateY(0.5px); }
  button.sec { background: var(--surface-3); color: var(--acc); }
  button.sec:hover { background: #3c3f42; }
  button.danger { background: #5c1410; color: #f9dedc; border: 1px solid rgba(242,139,130,.35); }
  button.danger:hover { background: #731a15; }
  hr.divider { border: none; border-top: 1px solid var(--outline-subtle); margin: 18px 0; }
  .tabs { display: flex; gap: 6px; flex-wrap: wrap; }
  .tab { background: transparent; color: var(--muted); border: none; border-radius: 999px; font-weight: 500; transition: background .15s, color .15s; }
  .tab:hover { background: var(--surface-3); color: var(--fg); filter: none; box-shadow: none; }
  .tab.active { background: var(--acc-soft); color: var(--acc); font-weight: 600; }
  .panel { display: none; }
  .panel.active { display: block; }
  pre { background: #0e0f10; border: 1px solid var(--outline-subtle); border-radius: 12px; padding: 12px 14px; overflow: auto; max-height: 320px; font-size: 12px; white-space: pre-wrap; font-family: 'Roboto Mono', ui-monospace, monospace; line-height: 1.5; }
  pre:empty { display: none; }
  .part-box { border: 1px solid var(--outline); border-radius: 12px; padding: 12px; margin-top: 10px; background: var(--surface-2); }
  .streams-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 10px; margin: 10px 0; }
  .stream-item { background: var(--surface-2); border: 1px solid var(--outline-subtle); border-radius: 12px; padding: 10px 12px; font-size: 12px; }
  .alert { display: none; padding: 12px 16px; border-radius: 12px; font-size: 13px; border: 1px solid transparent; box-shadow: var(--shadow); }
  .alert.show { display: block; }
  .alert.err { background: #3e1412; color: #f9dedc; border-color: rgba(242,139,130,.35); }
  .alert.ok { background: #0f3220; color: #c4eed0; border-color: rgba(129,201,149,.35); }
  .file-label { font-size: 12px; color: var(--acc); cursor: pointer; display: inline-flex; align-items: center; gap: 6px; font-weight: 500; }
  details.adv { margin-top: 10px; background: var(--surface-2); border: 1px solid var(--outline-subtle); border-radius: 12px; padding: 10px 14px; }
  details.adv > summary { cursor: pointer; font-size: 12px; color: var(--muted); user-select: none; font-weight: 500; }
  details.adv > summary:hover { color: var(--fg); }
  .modal-backdrop { position: fixed; inset: 0; display: none; align-items: center; justify-content: center; background: rgba(0,0,0,.68); backdrop-filter: blur(4px); z-index: 20; padding: 24px; }
  .modal-card { width: min(920px, 96vw); max-height: 92vh; display: flex; flex-direction: column; background: var(--surface); border: 1px solid var(--outline); border-radius: 22px; padding: 20px 22px; box-shadow: 0 24px 64px rgba(0,0,0,.6); }
  .sidebar .tabs { display: flex; flex-direction: column; gap: 3px; }
  .sidebar .tab { width: 100%; text-align: left; font-size: 12px; padding: 9px 14px; }
  .sidebar label { font-size: 11px; }
  .snav-title { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .08em; margin: 6px 0 6px; font-weight: 600; }
  .stream-nav-item { display: block; width: 100%; text-align: left; background: transparent; color: var(--fg); border: none; border-radius: 12px; padding: 8px 12px; font-size: 12px; margin-bottom: 3px; cursor: pointer; font-family: 'Roboto Mono', ui-monospace, monospace; transition: background .15s; }
  .stream-nav-item:hover { background: var(--surface-3); filter: none; box-shadow: none; }
  .stream-nav-item .meta { color: var(--muted); font-size: 10px; display: block; margin-left: 2px; margin-top: 2px; }
  .brief-row { border: 1px solid var(--outline); border-radius: 12px; padding: 12px; margin-bottom: 10px; background: var(--surface-2); }
  .brief-row textarea { min-height: 64px; }
  .brief-row .brief-fields { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 8px; }
  .brief-row .brief-fields input { flex: 1; min-width: 140px; font-size: 12px; padding: 7px 10px; }
  .brief-row .brief-del { background: transparent; color: var(--err); border: 1px solid rgba(242,139,130,.3); font-size: 11px; padding: 4px 10px; float: right; }
  .brief-row .brief-del:hover { background: rgba(242,139,130,.12); box-shadow: none; }
  h3 { font-weight: 500; font-size: 15px; letter-spacing: .15px; margin: 0 0 10px; }
  .review-text { flex: 1; min-height: 280px; }
  .review-meta { font-size: 12px; color: var(--muted); margin-top: 6px; }
  code { background: var(--surface-3); border-radius: 5px; padding: 1px 6px; font-size: 12px; font-family: 'Roboto Mono', ui-monospace, monospace; }
  @media (max-width: 900px) {
    .layout { flex-direction: column; }
    .sidebar { width: 100%; position: static; max-height: none; }
  }
</style>
</head>
<body>
<header>
  <div>
    <strong>ThreadPass</strong> <span class="badge">thp web · 127.0.0.1 Ephemeral Shell · Zero Daemon</span>
  </div>
  <div class="row">
    <button class="sec" onclick="runUiAction('fsckOut', refreshStatus)">刷新状态</button>
    <button class="danger" onclick="shutdownServer()">关闭服务</button>
  </div>
</header>
<div id="reviewModal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="reviewTitle">
  <div class="modal-card">
    <h3 id="reviewTitle" style="margin-top:0;">确认操作</h3>
    <div id="reviewMeta" class="review-meta"></div>
    <pre id="reviewText" class="review-text" tabindex="0"></pre>
    <div class="row" style="justify-content:flex-end;margin-top:12px;">
      <button id="reviewCancel" class="sec" type="button">取消</button>
      <button id="reviewApprove" type="button">确认并继续</button>
    </div>
  </div>
</div>
<main>
  <datalist id="streamIdsList"></datalist>
  <div class="layout">
  <aside class="sidebar">
  <div class="bar">
    <div style="display:flex;align-items:center;justify-content:space-between;">
      <label style="margin:0;">分层导航（只读发现，点击即选）</label>
      <button class="sec" style="padding:2px 10px;font-size:11px;" onclick="loadNavProjects()">刷新</button>
    </div>
    <div id="navProjects" style="margin-top:6px;max-height:130px;overflow-y:auto;"></div>
    <div id="navThreads" style="margin-top:4px;max-height:130px;overflow-y:auto;"></div>
  </div>
  <div class="bar">
    <div class="row">
      <div style="flex:1; min-width:150px;"><label>Project ID</label><input id="projectId" type="text" /></div>
      <div style="flex:1; min-width:150px;"><label>Thread ID</label><input id="threadId" type="text" /></div>
      <div style="flex:2; min-width:200px;"><label>Main 初始化目标（可选 Summary）</label><input id="initSummary" type="text" placeholder="Initialize ThreadPass Main coordination stream." /></div>
      <div style="align-self:flex-end; display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
        <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
          <input id="initConfirm" type="checkbox" /> 确认目标并授权
        </label>
        <button onclick="runUiAction('adoptOut', initThread)">初始化主线</button>
      </div>
    </div>
    <details class="adv">
      <summary>高级初始化参数（Main Stream / Workspace / 定位符）</summary>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:140px;"><label>Main Stream ID（可选）</label><input id="initMainStream" type="text" placeholder="strm_main" /></div>
        <div style="flex:1; min-width:180px;"><label>Workspace 目录（可选）</label><input id="initWorkspace" type="text" placeholder="例如 C:\\Projects\\ThreadPass" /></div>
        <div style="flex:2; min-width:200px;"><label>本地会话文件路径（可选）</label><input id="initTranscriptPath" type="text" placeholder="例如 C:\\Users\\...\\transcript_full.jsonl" /></div>
        <div style="flex:1; min-width:160px;"><label>Transcript 备注（可选）</label><input id="initTranscriptNote" type="text" placeholder="可选来源备注" /></div>
      </div>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:130px;"><label>云端宿主（可选）</label><input id="initCloudHost" type="text" placeholder="如 grok_bot" /></div>
        <div style="flex:1; min-width:130px;"><label>Host Session ID（可选）</label><input id="initHostSess" type="text" placeholder="可选会话 ID" /></div>
        <div style="flex:1; min-width:130px;"><label>Hostname（可选）</label><input id="initMachine" type="text" placeholder="可选主机名" /></div>
        <div style="flex:1; min-width:140px;"><label>Machine Fingerprint（可选）</label><input id="initMachineFp" type="text" placeholder="mach_xxx" /></div>
        <div style="flex:1; min-width:160px;"><label>Remote URI（可选）</label><input id="initRemoteUri" type="text" placeholder="可选远程 URI" /></div>
      </div>
      <div class="row" style="margin-top:8px;">
        <label class="file-label">可选：上传初始原始会话副本（自动脱敏）<input id="initUploadFile" type="file" accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" /></label>
      </div>
    </details>
  </div>

    <div class="card" style="padding:10px 12px;"><div class="snav-title">会话流导航</div><div id="streamNav"><span style="font-size:11px;color:var(--muted);">刷新状态后显示</span></div></div>
  <details class="adv"><summary style="font-size:12px;">更多高级操作（调试用）</summary>
  <div class="tabs" style="margin-top:6px;">
    <button class="tab" onclick="showTab('adopt', this)">1. 导入外部对话</button>
    <button class="tab" onclick="showTab('reconcile', this)">2. 合并多条记录</button>
    <button class="tab" onclick="showTab('handoff', this)">3. 备份、交接与派发</button>
    <button class="tab" onclick="showTab('fsck', this)">4. 检查、权限与设备</button>
    <button class="tab" onclick="showTab('lifecycle', this)">5. 恢复与宿主工具</button>
    <button class="tab" onclick="showTab('deploy', this)">6. 同步与灾备</button>
  </div>

  </details>
  <details class="adv"><summary style="font-size:12px;">高级治理（分叉修复 / 支线结案 / 切换主线）</summary>
  <div style="padding:6px 4px; font-size:12px; display:grid; gap:8px;">
    <div style="border:1px solid #444; padding:6px; border-radius:4px;">
      <b>分叉修复打包</b>——同一条流出现两个分叉头时，自动打包全部分叉头交给 AI 合回单线（禁止混入外源）
      <label style="display:block;">目标流 ID<input id="healTarget" type="text" placeholder="strm_..." /></label>
      <button onclick="runUiAction('govOut', doHealPack)">生成修复包</button>
    </div>
    <div style="border:1px solid #444; padding:6px; border-radius:4px;">
      <b>支线结案</b>——需签名确认；标记为废弃或驳回的支线不可再作为合并来源
      <label style="display:block;">目标流 ID<input id="decideStream" type="text" placeholder="strm_..." /></label>
      <label style="display:block;">结案结论<select id="decideKind"><option value="branch_abandoned">branch_abandoned（废弃，不再使用）</option><option value="result_accepted">result_accepted（验收通过）</option><option value="result_rejected">result_rejected（驳回不用）</option></select></label>
      <label style="display:block;">备注原因<input id="decideReason" type="text" placeholder="可选" /></label>
      <button onclick="runUiAction('govOut', doDecide)">确认结案</button>
    </div>
    <div style="border:1px solid #444; padding:6px; border-radius:4px;">
      <b>切换主线（禅让）</b>——把 Main 权限正式移交给指定流，原 Main 降格为普通支线并保留全部历史
      <label style="display:block;">新主线流 ID<input id="abdicateTo" type="text" placeholder="strm_..." /></label>
      <label style="display:block;">备注原因<input id="abdicateReason" type="text" placeholder="可选" /></label>
      <button onclick="runUiAction('govOut', doAbdicate)">确认切换主线</button>
    </div>
    <pre id="govOut" style="font-size:11px; max-height:140px; overflow:auto;"></pre>
  </div>
  </details>
  </aside>
  <div class="maincol">
  <div id="uiAlert" class="alert" role="status"></div>

  <section class="card" style="margin-bottom:12px;">
    <h3 style="margin-top:0;">存入记录 (Save)<span style="font-size:12px;color:var(--muted);font-weight:normal;"> — 自动识别：导入新 AI 对话 / 追加到已有流 / 从本机日志拉取</span></h3>
    <div class="row">
      <div style="flex:1; min-width:150px;"><label>已有流 Stream ID（仅续写已有流时填，导入新 AI 请留空）</label><input id="saveStream" type="text" list="streamIdsList" /></div>
      <div style="flex:1; min-width:150px;"><label>新来源名 Source Label（导入新 AI 时填）</label><input id="saveSource" type="text" placeholder="ai_1" /></div>
      <div style="flex:1; min-width:150px;"><label>Host Session ID（可选）</label><input id="saveHostSess" type="text" /></div>
      <div style="flex:2; min-width:200px;"><label>文件（可选，.md/.json/.txt；多个分片会按文件名顺序自动拼成一条，多个独立 AI 请勾下方「每个文件单独存一条」）</label><input id="saveFiles" type="file" multiple /></div>
      <div style="flex:1; min-width:150px;"><label>基线锚点 Base Anchor ID（续写校验用，可选）</label><input id="saveBaseAnchor" type="text" placeholder="anc_..." /></div>
    </div>
    <label style="display:block;margin-top:8px;">或直接粘贴文本<textarea id="saveText" rows="3" style="width:100%;" placeholder="粘贴 AI 回复 / checkpoint JSON / 原始对话"></textarea></label>
    <div class="row" style="margin-top:8px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="saveConfirm" type="checkbox" /> 我已核对原文并签名授权（设为最高信任等级 human_authority）
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="saveForeignCanonical" type="checkbox" /> 允许导入来自其他线程的规范导出（foreign-canonical）
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="saveIndependent" type="checkbox" /> 每个文件单独存一条（多 AI 批量导入）
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="saveIsReceipt" type="checkbox" /> 这是 AI 合并后的回执（用于收尾落账）
      </label>
      <button onclick="runUiAction('saveOut', doSave)">存入</button>
    </div>
    <div class="row" id="saveReceiptRow" style="margin-top:8px;display:none;">
      <div style="flex:1; min-width:170px;"><label>合并信封 ID（必填）</label><input id="saveReceiptPack" type="text" placeholder="env_..." /></div>
      <div style="flex:2; min-width:200px;"><label>合并来源流（可选——留空自动按信封读取，逗号分隔）</label><input id="saveReceiptSources" type="text" placeholder="留空 = 按信封自动解析" /></div>
      <div style="flex:2; min-width:200px;"><label>只确认这些冲突主题（可选，逗号分隔）</label><input id="saveReceiptTopics" type="text" placeholder="留空 = 暂无冲突需要确认" /></div>
      <div style="flex:1; min-width:130px; display:flex; align-items:flex-end;"><label style="display:flex; gap:4px; align-items:center;"><input id="saveReceiptConfirmAll" type="checkbox" />确认全部冲突</label></div>
    </div>
    <details class="adv" style="margin-top:8px;">
      <summary>从本机应用日志拉取</summary>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:140px;"><label>Stream ID</label><input id="saveHostStream" type="text" list="streamIdsList" /></div>
        <div style="flex:1; min-width:140px;"><label>宿主产品（可选路由门禁）</label><select id="saveHostProduct">
          <option value="">不指定</option>
          <option value="claude-code">claude-code</option>
          <option value="codex">codex</option>
          <option value="gemini-cli">gemini-cli</option>
          <option value="grok">grok</option>
        </select></div>
        <div style="flex:2; min-width:180px;"><label>扫描根目录（可选）</label><input id="saveHostRoots" type="text" />
        <input id="saveHostMaxEvents" type="number" min="1" value="1" title="单次最大采集事件数（与 CLI --max-events 默认一致）" style="width:110px;align-self:flex-end;" /></div>
        <div style="align-self:flex-end;"><button onclick="runUiAction('saveOut', doSaveFromHost)">拉取并存入</button></div>
      </div>
    </details>
    <pre id="saveOut" style="margin-top:8px;"></pre>
  </section>

  <section class="card" style="margin-bottom:12px;">
    <h3 style="margin-top:0;">导出 / 合并 / 派发 (Out)<span style="font-size:12px;color:var(--muted);font-weight:normal;"> — 先选你要做的操作，再填对应栏位；冲突选项会自动隐藏</span></h3>
    <div class="row">
      <div style="flex:1; min-width:220px;"><label>操作类型（切换时只提交当前显示的参数）</label>
        <select id="outShape" onchange="onOutShapeChange()">
          <option value="handoff" selected>续聊交接（1→1：打包当前进度给下一位 AI 继续）</option>
          <option value="migrate">迁移窗口（1→1：换新窗口继续，并作废旧窗口写入）</option>
          <option value="dispatch">拆分派活（1→多：拆出多个并行子任务支线）</option>
          <option value="merge">合并汇总（多→1：把多条流汇成 1 条目标流）</option>
          <option value="compound">一键汇总再拆分（多→多：先直接合并，再马上派发新子任务）</option>
        </select>
      </div>
    </div>
    <div id="outShapeHint" style="font-size:12px;color:var(--muted);margin-top:4px;"></div>
    <div class="row" data-shapes="handoff migrate dispatch">
      <div style="flex:1; min-width:150px;"><label>从哪条流导出（留空默认当前主线 Main）</label><input id="outStream" type="text" list="streamIdsList" /></div>
    </div>
    <div class="row" data-shapes="migrate">
      <div style="flex:1; min-width:150px;"><label>目标新宿主窗口 ID（必填）</label><input id="outHostSess" type="text" /></div>
    </div>
    <div class="row" data-shapes="merge compound">
      <div style="flex:2; min-width:200px;"><label>要合并的来源流（逗号分隔，≥2 条；仅 1 条需勾选下方「单条吸收」）</label><input id="outSources" type="text" placeholder="strm_a, strm_b" /></div>
    </div>
    <div class="row" data-shapes="merge compound">
      <div style="flex:1; min-width:170px;"><label>合进哪条现有流（留空 = 合进主线 Main）</label><input id="outTargetStream" type="text" placeholder="默认合进 Main" /></div>
      <div style="flex:1; min-width:170px;"><label>或合出一条全新流 ID（与左栏二选一）</label><input id="outNewTargetStream" type="text" placeholder="如 strm_j（填写尚不存在的新 ID）" /></div>
    </div>
    <div class="row" style="margin-top:6px;" data-shapes="merge">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="outMechanical" type="checkbox" /> 不请外部 AI 总结，直接原地拼合（机械合并，生成草稿后签名确认）
      </label>
      <span style="font-size:12px;color:var(--muted);align-self:center;">不勾选：打包发给 AI 做结论整合；勾选：原样并集后签名落账</span>
    </div>
    <div class="row" style="margin-top:6px;" data-shapes="merge">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="outAbsorb" type="checkbox" /> 单条吸收 absorb（确认只合并这一条流，不是漏填）
      </label>
      <span style="font-size:12px;color:var(--muted);align-self:center;">仅当上面只填了 1 条来源流时勾选（外部合成与机械合并均适用）；多源请勿勾选</span>
    </div>
    <div class="row" style="margin-top:8px;" data-shapes="handoff migrate merge compound">
      <div style="flex:1; min-width:200px;"><label>本轮目标说明（可选；在合并/复合模式下作为 mainGoal）</label><input id="outGoal" type="text" /></div>
    </div>
    <div style="margin-top:8px;" data-shapes="dispatch compound">
      <label style="display:block;">子任务列表（每行独立配置工作区/权限/产物。合并并派发模式不支持 actAsMain，如需该权限请用下方高级区单次派发）</label>
      <div id="briefRows"></div>
      <button type="button" class="sec" style="font-size:12px;padding:5px 10px;" onclick="addBriefRow()">＋ 添加任务</button>
    </div>
    <label data-shapes="dispatch" style="display:flex;align-items:center;gap:6px;margin:6px 0 0;color:var(--fg);">
      <input id="outConfirmBriefs" type="checkbox" /> 逐份审阅并签发任务书授权凭证（human_authority；合并并派发模式会在最终确认时统一绑定，无需逐份勾选）
    </label>
    <details class="adv" style="margin-top:8px;">
      <summary>高级参数（预算 / 附件 / 迁移与分裂选项）</summary>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:130px;"><label>每轮字符预算</label><input id="outLimit" type="number" value="24000" /></div>
        <div style="flex:1; min-width:170px;"><label>Workspace 目录（可选）</label><input id="outWorkspace" type="text" /></div>
        <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);align-self:flex-end;"><input id="outWriteAtt" type="checkbox" checked /> 写信封附件</label>
        <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);align-self:flex-end;"><input id="outWriteParts" type="checkbox" /> 写分片附件</label>
      </div>
      <div class="row" style="margin-top:8px;">
        <label data-shapes="migrate" style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);"><input id="outTargetHarvested" type="checkbox" /> 迁移目标已收割（target-harvested）</label>
        <label data-shapes="dispatch compound" style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);"><input id="outRequireDR" type="checkbox" /> 分裂要求灾备冗余（require-disaster-redundant）</label>
      </div>
    </details>
    <div class="row" style="margin-top:8px;">
      <button onclick="runUiAction('outOut', doOut)">生成 / ① 生成合并草稿</button>
      <span style="font-size:12px;color:var(--muted);align-self:center;">直接合并与合并并派发分两步：先预览草稿，再由本人确认执行</span>
    </div>
    <div id="outDraftArea" style="display:none;margin-top:8px;">
      <label style="display:block;">合并草稿预览（系统自动汇总，只读，确认时按原样校验）</label>
      <textarea id="outDraft" rows="10" style="width:100%;" readonly></textarea>
      <div id="outMergeConflicts" style="margin-top:4px;font-size:12px;"></div>
      <div id="outMergeShape" style="margin-top:4px;font-size:12px;color:var(--muted);"></div>
      <div class="row" style="margin-top:8px;">
        <button onclick="runUiAction('outOut', doOutCommit)">② 确认并执行</button>
        <span style="font-size:12px;color:var(--muted);align-self:center;">确认步骤不可省略：草稿内容经本地一次性确认码绑定；若后续派发失败，会明确提示合并已保存，避免重复合并</span>
      </div>
    </div>
    <pre id="outOut" style="margin-top:8px;"></pre>
    <div id="outParts"></div>
  </section>


  <section id="panel-adopt" class="card panel">
    <h3>收编外部 AI 会话（支持结构化 JSON 或直接粘贴原始对话兜底）</h3>
    <div class="row">
      <div style="flex:1;"><label>Source Label（如 ai_gpt / ai_claude / ai_1）</label><input id="adoptSource" type="text" value="external_ai_1" /></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('adoptOut', () => copyAdoptPrompt(this))">复制整理提示词</button></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <div style="flex:2; min-width:220px;"><label>原宿主本地会话文件路径（可选，同机 grep 定位）</label><input id="adoptTranscriptPath" type="text" placeholder="例如 C:\\Users\\...\\transcript_full.jsonl" /></div>
      <div style="flex:1; min-width:150px;"><label>Transcript 备注（可选）</label><input id="adoptTranscriptNote" type="text" placeholder="可选来源备注" /></div>
      <div style="flex:1; min-width:140px;"><label>云端宿主标识（可选，无本地日志时）</label><input id="adoptCloudHost" type="text" placeholder="如 devin_cloud / web_gpt" /></div>
      <div style="flex:1; min-width:140px;"><label>Host Session ID（可选）</label><input id="adoptHostSess" type="text" placeholder="可选会话 ID" /></div>
    </div>
    <div class="row" style="margin-top:8px; justify-content:space-between;">
      <label class="file-label">可选：上传 Web 端原始会话文件备份（脱敏存入本地 blob）<input id="adoptUploadFile" type="file" accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" /></label>
    </div>
    <details class="adv">
      <summary>高级参数（Workspace / 机器标记 / 远端 URI / Foreign Canonical）</summary>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:180px;"><label>Workspace 目录（可选）</label><input id="adoptWorkspace" type="text" placeholder="例如 C:\\Projects\\ThreadPass" /></div>
        <div style="flex:1; min-width:130px;"><label>Hostname（可选）</label><input id="adoptMachine" type="text" placeholder="可选主机名" /></div>
        <div style="flex:1; min-width:140px;"><label>Machine Fingerprint（可选）</label><input id="adoptMachineFp" type="text" placeholder="mach_xxx" /></div>
        <div style="flex:1; min-width:160px;"><label>Remote URI（可选）</label><input id="adoptRemoteUri" type="text" placeholder="可选远程 URI" /></div>
      </div>
      <div class="row" style="margin-top:8px;">
        <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
          <input id="adoptForeignCanonical" type="checkbox" /> 允许导入外来 ThreadPass Canonical 信封 (--foreign-canonical)
        </label>
      </div>
    </details>
    <div class="row" style="justify-content:space-between; margin-top:10px;">
      <label style="margin:0;">粘贴源 AI 回复或原始对话全文（支持按顺序粘贴/多选拖放或追加多份分片 .md/.txt，自动脱敏 + 防重复收编反查）</label>
      <div class="row" style="gap:10px;">
        <label class="file-label">选择文件导入(可多选)<input type="file" multiple accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" style="display:none;" onchange="loadFileInto('adoptText', this)" /></label>
        <label class="file-label">+ 追加分片文件(可多选)<input type="file" multiple accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" style="display:none;" onchange="appendFileInto('adoptText', this)" /></label>
      </div>
    </div>
    <textarea id="adoptText" placeholder="在此粘贴、拖放或追加外部 AI 输出的单段/多段 JSON 交接块或原始聊天记录..."></textarea>
    <div class="row" style="margin-top:8px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="adoptConfirm" type="checkbox" /> 我已审阅上述确切原文并签发哈希绑定人类授权凭证（human_authority）
      </label>
      <button onclick="runUiAction('adoptOut', doAdopt)">导入对话</button>
    </div>
    <pre id="adoptOut"></pre>
  </section>

  <section id="panel-reconcile" class="card panel">
    <h3>批量收编并一键出合并包 (Batch Pack)</h3>
    <p style="color:var(--muted);font-size:12px;margin:4px 0;">一次拖入多份 AI 回复 / .md 文件，自动按文件名推 source_label（可改），先全量校验再提交，任一来源解析失败零写入。</p>
    <div class="row">
      <div style="flex:2; min-width:220px;"><label>批量文件（多选）</label><input id="bpFiles" type="file" multiple onchange="bpSyncLabels()" /></div>
      <div style="flex:2; min-width:200px;"><label>本轮合并目标（可选）</label><input id="bpGoal" type="text" /></div>
    </div>
    <div id="bpLabelRows" style="margin-top:8px;"></div>
    <div class="row" style="margin-top:8px;gap:12px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);"><input id="bpWriteAtt" type="checkbox" /> 落盘完整 .md</label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);"><input id="bpWriteParts" type="checkbox" /> 落盘分片 .md</label>
      <button onclick="runUiAction('recOut', doBatchPack)">批量导入并打包</button>
    </div>
    <hr class="divider" />
    <h3>显式多源合并（选择要纳入合并目标的会话流）</h3>
    <div id="streamsChecklist" class="streams-grid"></div>
    <div class="row">
      <div style="flex:2; min-width:200px;"><label>合并目标说明</label><input id="recGoal" type="text" value="" placeholder="留空自动生成" /></div>
      <div style="flex:1; min-width:180px;"><label>工作区目录（可选）</label><input id="recWorkspace" type="text" placeholder="例如 C:\\Projects\\ThreadPass" /></div>
    </div>
    <div class="row" style="margin-top:6px;">
      <div style="flex:1; min-width:170px;"><label>目标流（留空默认 Main）</label><input id="recTargetStream" type="text" list="streamIdsList" placeholder="strm_d" /></div>
      <div style="flex:1; min-width:170px;"><label>全新目标流（与目标流互斥）</label><input id="recNewTargetStream" type="text" placeholder="strm_j" /></div>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);align-self:end;"><input id="recAbsorb" type="checkbox" /> 单源吸收 absorb</label>
    </div>
    <div class="row" style="margin-top:8px; gap:12px;">
      <label>单次粘贴上限 (chars)：<input id="recLimit" type="text" value="24000" style="width:90px;display:inline;" /></label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="recWriteAtt" type="checkbox" /> 落盘完整 .md
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="recWriteParts" type="checkbox" /> 落盘分片 .md
      </label>
      <button onclick="runUiAction('recOut', packReconcile)">生成合并包</button>
      <button class="sec" onclick="downloadBundleFull('reconcile')">下载完整 .md</button>
      <button class="sec" onclick="downloadBundleParts('reconcile')">下载分片 .md</button>
    </div>
    <div id="recParts"></div>
    <div class="row" style="justify-content:space-between; margin-top:12px;">
      <label style="margin:0;">粘贴合并 AI 返回的 ReconciliationReceipt（支持多选/拖放多份分片 .md 或纯文本总结）</label>
      <div class="row" style="gap:10px;">
        <label class="file-label">选择文件导入(可多选)<input type="file" multiple accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" style="display:none;" onchange="loadFileInto('recReceipt', this)" /></label>
        <label class="file-label">+ 追加分片文件(可多选)<input type="file" multiple accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" style="display:none;" onchange="appendFileInto('recReceipt', this)" /></label>
      </div>
    </div>
    <textarea id="recReceipt" placeholder="粘贴、拖放或追加单段/多段 JSON ReconciliationReceipt 或总结文本"></textarea>
    <div class="row" style="margin-top:8px;">
      <div style="flex:2; min-width:200px;"><label>合并 AI 原生会话文件路径（可选）</label><input id="recTranscriptPath" type="text" placeholder="可选本地日志路径" /></div>
      <div style="flex:1; min-width:150px;"><label>Transcript 备注（可选）</label><input id="recTranscriptNote" type="text" placeholder="可选来源备注" /></div>
      <div style="flex:1; min-width:140px;"><label>云端宿主（可选）</label><input id="recCloudHost" type="text" placeholder="如 claude_web" /></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <label class="file-label">可选：上传合并 AI 原始会话副本（自动脱敏）<input id="recUploadFile" type="file" accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" /></label>
    </div>
    <details class="adv">
      <summary>高级参数（Workspace / Host Session / 机器标记 / 远端 URI）</summary>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:170px;"><label>Workspace 目录（可选）</label><input id="recCommitWorkspace" type="text" placeholder="默认复用上方或留空" /></div>
        <div style="flex:1; min-width:130px;"><label>Host Session ID（可选）</label><input id="recHostSess" type="text" placeholder="可选会话 ID" /></div>
        <div style="flex:1; min-width:130px;"><label>Hostname（可选）</label><input id="recMachine" type="text" placeholder="可选主机名" /></div>
        <div style="flex:1; min-width:140px;"><label>Machine Fingerprint（可选）</label><input id="recMachineFp" type="text" placeholder="mach_xxx" /></div>
        <div style="flex:1; min-width:160px;"><label>Remote URI（可选）</label><input id="recRemoteUri" type="text" placeholder="可选远程 URI" /></div>
      </div>
    </details>
    <div class="row" style="margin-top:8px;">
      <div style="flex:1; min-width:220px;"><label>Bound Reconcile Pack ID（生成信封时自动填入，防止来源漂移）</label><input id="recPackId" type="text" placeholder="env_xxx" /></div>
      <div style="flex:1; min-width:220px;"><label>仅确认指定冲突主题（可选，逗号分隔；留空=不确认任何冲突）</label><input id="recConfirmTopics" type="text" placeholder="Topic A, Topic B" /></div>
      <div style="display:flex; align-items:flex-end; padding-bottom:6px;"><label style="display:flex; gap:4px; align-items:center;"><input id="recConfirmAll" type="checkbox" /> 确认全部冲突</label></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="recConfirm" type="checkbox" checked /> 人工审阅确认合并裁决并绑定内容哈希（必选）
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="recNoConfirmConflicts" type="checkbox" /> 授权回执但不确认任何冲突
      </label>
      <button onclick="runUiAction('recOut', commitReconcile)">保存合并结果</button>
    </div>
    <pre id="recOut"></pre>
  </section>

  <section id="panel-handoff" class="card panel">
    <h3>A. 阶段备份回 Main / 子流 (Checkpoint Ingest)</h3>
    <div class="row">
      <div style="flex:1;"><label>Stream ID（留空默认 Main）</label><input id="ckptStream" type="text" list="streamIdsList" placeholder="例如 main 或 sub_a" /></div>
      <div style="flex:1;"><label>Base Anchor ID（防过期提交校验，可选）</label><input id="ckptBaseAnchor" type="text" placeholder="anc_xxx（点击右侧按钮自动填入）" /></div>
      <div style="flex:1;"><label>工作区目录（可选）</label><input id="ckptWorkspace" type="text" placeholder="例如 C:\\Projects\\ThreadPass" /></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('hoOut', () => copyCheckpointPrompt(this))">复制备份提示词</button></div>
    </div>
    <div class="row" style="justify-content:space-between; margin-top:8px;">
      <label style="margin:0;">粘贴 AI 返回的检查点 JSON（支持多选/拖放多份分片 .md 或对话原文）</label>
      <div class="row" style="gap:10px;">
        <label class="file-label">选择文件导入(可多选)<input type="file" multiple accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" style="display:none;" onchange="loadFileInto('ckptText', this)" /></label>
        <label class="file-label">+ 追加分片文件(可多选)<input type="file" multiple accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" style="display:none;" onchange="appendFileInto('ckptText', this)" /></label>
      </div>
    </div>
    <textarea id="ckptText" placeholder="粘贴、拖放或追加单段/多段检查点 JSON 或新阶段对话原文..."></textarea>
    <div class="row" style="margin-top:8px;">
      <div style="flex:2; min-width:200px;"><label>当前 AI 原生会话文件路径（可选）</label><input id="ckptTranscriptPath" type="text" placeholder="可选本地日志路径" /></div>
      <div style="flex:1; min-width:150px;"><label>Transcript 备注（可选）</label><input id="ckptTranscriptNote" type="text" placeholder="可选来源备注" /></div>
      <div style="flex:1; min-width:140px;"><label>云端宿主（可选）</label><input id="ckptCloudHost" type="text" placeholder="如 devin_cloud" /></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <label class="file-label">可选：上传该阶段原始会话副本（自动脱敏）<input id="ckptUploadFile" type="file" accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" /></label>
    </div>
    <details class="adv">
      <summary>高级参数（信箱回执 ACK / Host Session / 机器标记 / 远端 URI）</summary>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:140px;"><label>Ack Batch ID（可选）</label><input id="ckptAckBatch" type="text" placeholder="batch_xxx" /></div>
        <div style="flex:1; min-width:160px;"><label>Ack Message IDs（逗号分隔，可选）</label><input id="ckptAckMsgs" type="text" placeholder="msg_1,msg_2" /></div>
        <div style="flex:1; min-width:130px;"><label>Host Session ID（可选）</label><input id="ckptHostSess" type="text" placeholder="可选会话 ID" /></div>
        <div style="flex:1; min-width:130px;"><label>Hostname（可选）</label><input id="ckptMachine" type="text" placeholder="可选主机名" /></div>
        <div style="flex:1; min-width:140px;"><label>Machine Fingerprint（可选）</label><input id="ckptMachineFp" type="text" placeholder="mach_xxx" /></div>
        <div style="flex:1; min-width:160px;"><label>Remote URI（可选）</label><input id="ckptRemoteUri" type="text" placeholder="可选远程 URI" /></div>
        <div style="flex:1; min-width:140px;"><label>Host Window Epoch（JSON 缺失时补填）</label><input id="ckptHostWindowEpoch" type="text" placeholder="例如 1" /></div>
      </div>
    </details>
    <div class="row" style="margin-top:8px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="ckptConfirm" type="checkbox" /> 我已审阅原文并签发哈希绑定授权凭证
      </label>
      <button onclick="runUiAction('hoOut', doIngest)">保存检查点</button>
    </div>

    <hr class="divider" />
    <h3>B. 跨宿主续聊 (Handoff Pack)</h3>
    <div class="row">
      <div style="flex:1; min-width:160px;"><label>Target Stream ID（留空默认 Main）</label><input id="hoStream" type="text" list="streamIdsList" /></div>
      <div style="flex:2; min-width:180px;"><label>本轮目标覆盖 Goal（可选）</label><input id="hoGoal" type="text" placeholder="可选：覆盖默认 anchor summary 目标" /></div>
      <div style="flex:1; min-width:160px;"><label>工作区目录（可选）</label><input id="hoWorkspace" type="text" placeholder="例如 C:\\Projects\\ThreadPass" /></div>
      <div style="width:130px;"><label>单次上限 (chars)</label><input id="hoLimit" type="text" value="24000" /></div>
    </div>
    <div class="row" style="margin-top:8px; gap:12px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="hoWriteAtt" type="checkbox" /> 落盘完整 .md
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="hoWriteParts" type="checkbox" /> 落盘分片 .md
      </label>
      <button onclick="runUiAction('hoOut', unifiedHandoff)">生成续聊包 / 迁移</button>
      <button class="sec" onclick="downloadBundleFull('handoff')">下载完整 .md</button>
      <button class="sec" onclick="downloadBundleParts('handoff')">下载分片 .md</button>
    </div>
    <div class="row" style="margin-top:8px; gap:12px;">
      <div style="flex:1; min-width:180px;"><label>迁移到的宿主会话 ID（Host Session ID）</label><input id="hoMigrateHost" type="text" placeholder="目标窗口的 host_session_id" /></div>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="hoTargetHarvested" type="checkbox" /> 目标窗口原绑定流已先 checkpoint 收割
      </label>

    </div>
    <div id="hoParts"></div>

    <hr class="divider" />
    <h3>C. 派生独立 Subagent 子流 (Atomic Fork)</h3>
    <div class="row">
      <div style="flex:1;"><label>Origin Stream（留空默认 Main）</label><input id="forkOrigin" type="text" list="streamIdsList" /></div>
      <div style="flex:1;"><label>Source Anchor ID（可选，留空取 Origin 当前头）</label><input id="forkSourceAnchor" type="text" placeholder="anc_xxx" /></div>
      <div style="flex:1;"><label>Worker Stream Name（可选，如 sub_a）</label><input id="forkWorker" type="text" placeholder="sub_a" /></div>
      <div style="flex:1;"><label>独立工作区 / worktree 目录（可选）</label><input id="forkWs" type="text" /></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <div style="flex:2; min-width:220px;"><label>派生子流任务描述 (Fork Task Brief)</label><input id="forkTask" type="text" placeholder="Implement sub-module X" /></div>
      <div style="width:130px;"><label>单次上限 (chars)</label><input id="forkLimit" type="text" value="24000" /></div>
      <div style="align-self:flex-end;"><button onclick="runUiAction('hoOut', doFork)">派发子任务</button></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="downloadBundleFull('fork')">下载完整 .md</button></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="downloadBundleParts('fork')">下载分片 .md</button></div>
    </div>
    <div class="row" style="margin-top:6px; gap:16px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="forkConfirm" type="checkbox" /> 人工审阅任务说明并签发 human_authority 授权凭证
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="forkActAsMain" type="checkbox" /> 以 Main 协调权威直接从子流分叉 (actAsMain)
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="forkWriteAtt" type="checkbox" /> 落盘完整 .md
      </label>
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="forkWriteParts" type="checkbox" /> 落盘分片 .md
      </label>
    </div>
    <div class="row" style="margin-top:8px;">
      <div style="flex:2; min-width:200px;"><label>子流原生会话路径（可选）</label><input id="forkTranscriptPath" type="text" placeholder="可选本地日志路径" /></div>
      <div style="flex:1; min-width:150px;"><label>Transcript 备注（可选）</label><input id="forkTranscriptNote" type="text" placeholder="可选来源备注" /></div>
      <div style="flex:1; min-width:140px;"><label>子流云端宿主（可选）</label><input id="forkCloudHost" type="text" placeholder="如 devin_cloud" /></div>
    </div>
    <details class="adv">
      <summary>高级参数（灾备门禁 / Host Session / 机器标记 / 远端 URI / 上传副本）</summary>
      <div class="row" style="margin-top:8px; gap:16px;">
        <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
          <input id="forkRequireDisaster" type="checkbox" /> 要求独立灾备确认 (requireDisasterRedundant)
        </label>
      </div>
      <div class="row" style="margin-top:8px;">
        <div style="flex:1; min-width:130px;"><label>Host Session ID（可选）</label><input id="forkHostSess" type="text" placeholder="可选会话 ID" /></div>
        <div style="flex:1; min-width:130px;"><label>Hostname（可选）</label><input id="forkMachine" type="text" placeholder="可选主机名" /></div>
        <div style="flex:1; min-width:140px;"><label>Machine Fingerprint（可选）</label><input id="forkMachineFp" type="text" placeholder="mach_xxx" /></div>
        <div style="flex:1; min-width:160px;"><label>Remote URI（可选）</label><input id="forkRemoteUri" type="text" placeholder="可选远程 URI" /></div>
      </div>
      <div class="row" style="margin-top:8px;">
        <label class="file-label">可选：上传子流原始会话副本（自动脱敏）<input id="forkUploadFile" type="file" accept=".md,.txt,.json,.jsonl,text/plain,text/markdown" /></label>
      </div>
    </details>
    <div id="forkPromptBox"></div>

    <hr class="divider" />
    <h3>D. 跨流异步发信 (Mailbox Send)</h3>
    <div class="row">
      <div style="flex:1;"><label>From Stream ID</label><input id="mbFrom" type="text" list="streamIdsList" placeholder="sub_a" /></div>
      <div style="flex:1;"><label>To Stream ID</label><input id="mbTo" type="text" list="streamIdsList" placeholder="main" /></div>
      <div style="flex:2;"><label>Message</label><input id="mbText" type="text" placeholder="Async note for target stream..." /></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('hoOut', doMailboxSend)">发送消息</button></div>
    </div>
    <div class="row" style="margin-top:6px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="mbConfirm" type="checkbox" /> 人工审阅消息并签发 human_authority 授权凭证
      </label>
    </div>

    <hr class="divider" />
    <h3>E. 定位本机会话文件 (Locate Transcript)</h3>
    <p style="color:var(--muted);font-size:13px;">在本机已知的转录目录中搜索该流的定位标记（Checkpoint / Handoff Prompt 里的 <code>thp-loc-…</code>），命中的文件登记为 operator_verified，并记录 session_file_id，换机器或换路径后仍可识别为同一会话文件。</p>
    <div class="row">
      <div style="flex:1;"><label>Stream ID（留空为 Main）</label><input id="locStream" type="text" list="streamIdsList" placeholder="main" /></div>
      <div style="flex:1;"><label>Session Beacon（可选）</label><input id="locSessionBeacon" type="text" placeholder="thp-sid-..." /></div>
      <div style="flex:2;"><label>搜索目录（每行一个，留空使用默认目录）</label><textarea id="locRoots" rows="2" placeholder="~/.claude/projects 等默认目录"></textarea></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('hoOut', doLocate)">查找并关联</button></div>
    </div>
    <div class="row" style="margin-top:6px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="locDryRun" type="checkbox" /> 只搜索，不登记 (dry run)
      </label>
    </div>

    <pre id="hoOut" style="margin-top:12px;"></pre>
  </section>

  <section id="panel-fsck" class="card panel">
    <h3>A. Lineage 状态、四步 fsck 核验重建与 Blob 回收 (GC)</h3>
    <div class="row">
      <button onclick="runUiAction('fsckOut', () => runFsck(false))">完整性检查</button>
      <button class="sec" onclick="runUiAction('fsckOut', () => runFsck(true))">重建本地索引</button>
      <div style="width:160px;"><label>GC 宽限期 (gracePeriodMs)</label><input id="gcGraceMs" type="text" value="0" /></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('fsckOut', runGc)">清理缓存与无用文件</button></div>
    </div>

    <hr class="divider" />
    <h3>B. 只读流明细查阅 (Peek)</h3>
    <div class="row">
      <div style="flex:1;"><label>Stream ID</label><input id="peekStream" type="text" list="streamIdsList" placeholder="选择或输入 stream_id" /></div>
      <div style="flex:1;"><label>起始事件 ID（可选）</label><input id="peekFromEvent" type="text" placeholder="evt_..." /></div>
      <div style="flex:1;"><label>结束事件 ID（可选）</label><input id="peekToEvent" type="text" placeholder="evt_..." /></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('fsckOut', doPeek)">查看详情</button></div>
    </div>

    <hr class="divider" />
    <h3>B2. 只读记忆检索 (Grep)</h3>
    <div class="row">
      <div style="flex:2;"><label>关键词 Query（必填）</label><input id="grepQuery" type="text" placeholder="搜索规范事件或已核验原始会话..." /></div>
      <div style="flex:1;"><label>Stream ID（可选，与 Session 互斥）</label><input id="grepStream" type="text" list="streamIdsList" placeholder="留空搜整个 Thread" /></div>
      <div style="flex:1;"><label>Session Beacon（可选，只搜该会话原文）</label><input id="grepSession" type="text" placeholder="thp-sid-..." /></div>
      <div style="width:90px;"><label>Max Hits</label><input id="grepMaxHits" type="text" value="20" /></div>
      <div style="width:110px;"><label>Max Bytes</label><input id="grepMaxOutputBytes" type="text" value="16384" /></div>
      <div style="width:110px;"><label>Snippet Chars</label><input id="grepMaxSnippetChars" type="text" value="300" /></div>
      <div style="flex:1;"><label>Cursor（翻页游标，可选）</label><input id="grepCursor" type="text" placeholder="next_cursor" /></div>
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('fsckOut', doGrep)">检索记忆</button></div>
    </div>

    <hr class="divider" />
    <h3>C. 子流派发授权管理 (Escrow Grants)</h3>
    <div class="row">
      <div style="flex:1;"><label>Grantee Stream ID</label><input id="grantGrantee" type="text" list="streamIdsList" placeholder="sub_a" /></div>
      <div style="width:120px;"><label>Max Spawns</label><input id="grantMaxSpawns" type="text" value="2" /></div>
      <div style="flex:1;"><label>Issuer Stream（留空默认 Main）</label><input id="grantIssuer" type="text" list="streamIdsList" placeholder="main" /></div>
      <div style="flex:1;"><label>Parent Grant ID（可选）</label><input id="grantParent" type="text" placeholder="gr_xxx" /></div>
      <div style="width:110px;"><label>Max Depth</label><input id="grantMaxDepth" type="text" value="2" /></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <label style="display:flex;align-items:center;gap:6px;margin:0;color:var(--fg);">
        <input id="grantCanRedelegate" type="checkbox" /> 允许受控再委派 (canRedelegate)
      </label>
      <button onclick="runUiAction('fsckOut', doGrantIssue)">授予子任务权限</button>
    </div>
    <div class="row" style="margin-top:10px;">
      <div style="flex:1;"><label>Grant ID（撤销目标）</label><input id="revokeGrantId" type="text" placeholder="gr_xxx" /></div>
      <div style="flex:2;"><label>撤销原因（可选）</label><input id="revokeReason" type="text" placeholder="Task completed / policy change" /></div>
      <div style="align-self:flex-end;"><button class="danger" onclick="runUiAction('fsckOut', doGrantRevoke)">撤销授权</button></div>
    </div>

    <hr class="divider" />
    <h3>D. 多设备信任密钥管理 (Trusted Devices)</h3>
    <div class="row">
      <button class="sec" onclick="runUiAction('fsckOut', doDeviceShow)">查看信任设备</button>
    </div>
    <div class="row" style="margin-top:8px;">
      <div style="flex:1;"><label>Peer Device ID</label><input id="devPinId" type="text" placeholder="dev_xxx" /></div>
      <div style="flex:2;"><label>Public Key SPKI Base64</label><input id="devPinPubkey" type="text" placeholder="MCowBQYDK2VwAyEA..." /></div>
      <div style="flex:1;"><label>Thread Scope（可选）</label><input id="devPinThread" type="text" placeholder="留空为 project 级" /></div>
      <div style="align-self:flex-end;"><button onclick="runUiAction('fsckOut', doDevicePin)">信任此设备</button></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <div style="flex:1;"><label>目标 Device ID</label><input id="devRevId" type="text" placeholder="dev_xxx" /></div>
      <div style="width:160px;">
        <label>目标状态</label>
        <select id="devRevStatus" >
          <option value="revoked">revoked (吊销)</option>
          <option value="retired">retired (正常轮换)</option>
        </select>
      </div>
      <div style="flex:2;"><label>历史钉死 txn ids（逗号分隔，可选）</label><input id="devRevPinnedTxns" type="text" placeholder="txn_...,txn_..." /></div>
      <div style="align-self:flex-end;"><button class="danger" onclick="runUiAction('fsckOut', doDeviceRevoke)">停用 / 移除设备</button></div>
    </div>

    <pre id="fsckOut" style="margin-top:12px;"></pre>
  </section>

  <section id="panel-lifecycle" class="card panel">
    <h3>A. 流生命周期观测 (Lifecycle Observe / Status)</h3>
    <div class="grid">
      <label>Stream ID <input id="lcStream" placeholder="strm_main" /></label>
      <label>状态 <select id="lcState">
        <option value="active">active (活跃)</option>
        <option value="suspected_unavailable">suspected_unavailable (疑似失联)</option>
        <option value="unavailable">unavailable (确认失联)</option>
        <option value="recovered">recovered (已恢复)</option>
      </select></label>
      <label>来源 Source <input id="lcSource" placeholder="operator" /></label>
      <label>证据 JSON（可选）<input id="lcEvidence" placeholder='{"note":"..."}' /></label>
      <div style="align-self:flex-end;display:flex;gap:8px;">
        <button onclick="runUiAction('lcOut', doLifecycleObserve)">记录状态</button>
        <button onclick="runUiAction('lcOut', doLifecycleStatus)">查看状态</button>
      </div>
    </div>

    <h3 style="margin-top:18px;">B. 恢复失联流 (Recover Stream)</h3>
    <p style="color:var(--muted);font-size:12px;margin:4px 0;">恢复只新增 recovery 谱系，永不改动原分支。</p>
    <div class="grid">
      <label>失联 Stream ID <input id="recStream" placeholder="strm_worker1" /></label>
      <label>新恢复流 ID（可选，留空自动生成）<input id="recRecoveryStream" placeholder="rec_xxxxxx" /></label>
      <label>源 Anchor ID（可选）<input id="recSourceAnchor" /></label>
      <label>恢复原因 <input id="recReason" placeholder="host crashed" /></label>
      <div style="align-self:flex-end;"><button onclick="runUiAction('lcOut', doRecoverStream)">创建恢复分支</button></div>
    </div>

    <h3 style="margin-top:18px;">C. 被动采集宿主转录 (Harvest Transcript)</h3>
    <div class="grid">
      <label>Stream ID <input id="hvStream" placeholder="strm_main" /></label>
      <label>宿主产品（可选，路由门禁）<select id="hvHost">
        <option value="">不指定</option>
        <option value="claude-code">claude-code</option>
        <option value="codex">codex</option>
        <option value="gemini-cli">gemini-cli</option>
        <option value="grok">grok</option>
      </select></label>
      <label>扫描根目录（可选，冒号/分号分隔）<input id="hvRoots" /></label>
      <label>最大事件数 <input id="hvMaxEvents" type="number" value="1" min="1" /></label>
      <div style="align-self:flex-end;"><button onclick="runUiAction('lcOut', doHarvest)">拉取宿主记录</button></div>
    </div>

    <h3 style="margin-top:18px;">D. 宿主描述符诊断 (Host List / Probe / Route)</h3>
    <div class="grid">
      <label>宿主产品（可选）<select id="hostProduct">
        <option value="">全部</option>
        <option value="claude-code">claude-code</option>
        <option value="codex">codex</option>
        <option value="gemini-cli">gemini-cli</option>
        <option value="grok">grok</option>
      </select></label>
      <div style="align-self:flex-end;display:flex;gap:8px;">
        <button onclick="runUiAction('lcOut', doHostList)">列出宿主</button>
        <button onclick="runUiAction('lcOut', doHostProbe)">检测环境</button>
        <button onclick="runUiAction('lcOut', doHostRoute)">测试路由</button>
      </div>
    </div>

    <h3 style="margin-top:18px;">E. 原生写回 (Native Resume Plan / Write)</h3>
    <p style="color:#fbbf24;font-size:12px;margin:4px 0;">高风险操作：写回前自动备份，写后验证失败自动回滚。必须通过真人确认挑战。</p>
    <div class="grid">
      <label>Stream ID <input id="nrStream" placeholder="strm_main" /></label>
      <label>Anchor ID <input id="nrAnchor" /></label>
      <label>目标文件路径 <input id="nrTarget" placeholder="/path/to/transcript.jsonl" /></label>
      <label>Host Version Fingerprint <input id="nrFingerprint" /></label>
    </div>
    <label style="display:block;margin-top:8px;">写入内容<textarea id="nrWriteText" rows="4" style="width:100%;"></textarea></label>
    <div style="display:flex;gap:8px;margin-top:8px;">
      <button onclick="runUiAction('lcOut', doNativeResumePlan)">预览写回计划</button>
      <button class="danger" onclick="runUiAction('lcOut', doNativeResumeWrite)">写回宿主</button>
    </div>

    <pre id="lcOut" style="margin-top:12px;"></pre>
  </section>

  <section id="panel-deploy" class="card panel">
    <h3>A. 部署 Profile 配置与镜像 (Profile List / Status / Set / Mirror)</h3>
    <p style="color:#fbbf24;font-size:12px;margin:4px 0 10px;"><strong>诚实边界：</strong>online-consensus 与 shared-log-cloud-object 目前是 <strong>process-local in-memory simulation mirror</strong>，不是生产级分布式后端；Local-Offline 仍是持久权威。任何镜像失败都必须显式处理，不能把模拟后端误当真实云端/网络共识。</p>
    <div class="row">
      <div style="width:250px;"><label>Profile</label><select id="profileKind" >
        <option value="local-offline">local-offline (默认持久权威)</option>
        <option value="online-consensus">online-consensus (内存 quorum simulation)</option>
        <option value="shared-log-cloud-object">shared-log-cloud-object (内存 object/log simulation)</option>
      </select></div>
      <div style="align-self:flex-end;display:flex;gap:8px;flex-wrap:wrap;">
        <button class="sec" onclick="runUiAction('deployOut', doProfileList)">查看模式</button>
        <button class="sec" onclick="runUiAction('deployOut', doProfileStatus)">当前状态</button>
        <button onclick="runUiAction('deployOut', doProfileSet)">应用配置</button>
        <button class="sec" onclick="runUiAction('deployOut', doProfileMirror)">执行镜像同步</button>
      </div>
    </div>
    <div id="profileSummary" class="part-box" style="display:none;margin-top:8px;"></div>

    <hr class="divider" />
    <h3>B. 离线同步包 (Sync Export / Import)</h3>
    <p style="color:var(--muted);font-size:12px;margin:4px 0 10px;">Export/Import 只移动 canonical artifacts 与显式信任证据；不会复制 SQLite、私钥或 nonce DB。Import 若携带 trust evidence/root pin，必须通过 Web 真人确认挑战。</p>
    <div class="row">
      <div style="flex:2;min-width:260px;"><label>Export 输出目录</label><input id="syncOutDir" type="text" placeholder="/tmp/threadpass-sync-package" /></div>
      <div style="align-self:flex-end;"><button onclick="runUiAction('deployOut', doSyncExport)">导出同步包</button></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <div style="flex:2;min-width:260px;"><label>Import Package 目录</label><input id="syncPackageDir" type="text" placeholder="/path/to/sync-package" /></div>
      <div style="flex:2;min-width:260px;"><label>Trusted root authorization refs（逗号分隔，可选）</label><input id="syncTrustRefs" type="text" placeholder="auth_hash_1,auth_hash_2" /></div>
      <div style="align-self:flex-end;"><button class="danger" onclick="runUiAction('deployOut', doSyncImport)">导入同步包</button></div>
    </div>

    <hr class="divider" />
    <h3>C. 灾备证据与恢复演练 (Disaster Verify / Status / Drill)</h3>
    <div class="row">
      <div style="align-self:flex-end;"><button class="sec" onclick="runUiAction('deployOut', doDisasterStatus)">查看灾备状态</button></div>
    </div>
    <div id="disasterSummary" class="part-box" style="display:none;margin-top:8px;"></div>
    <div class="row" style="margin-top:8px;">
      <div style="flex:2;min-width:240px;"><label>副本 package/artifact 目录</label><input id="disPackageDir" type="text" placeholder="/path/to/replica-or-sync-package" /></div>
      <div style="flex:1;min-width:180px;"><label>Replica Identity（独立故障域）</label><input id="disReplicaIdentity" type="text" placeholder="laptop-vm / usb-copy-01" /></div>
      <div style="flex:1;min-width:160px;"><label>Replica Channel</label><input id="disReplicaChannel" type="text" placeholder="usb / ssh / shared-folder" /></div>
    </div>
    <div class="row" style="margin-top:8px;">
      <button onclick="runUiAction('deployOut', doDisasterVerify)">验证并存档</button>
      <button class="sec" onclick="runUiAction('deployOut', doDisasterDrill)">仅演练</button>
    </div>
    <p style="color:var(--muted);font-size:12px;margin:6px 0 0;">Verify/Drill 在干净 THREADPASS_HOME 中独立导入并 fsck rebuild；不会复制 state.sqlite、私钥或 nonce DB。只有证据推导为 disaster_redundant 才能解除 fork 的灾备门禁。</p>

    <hr class="divider" />
    <h3>D. Profile 迁移往返演练 (Migrate Consensus / Shared-Log)</h3>
    <p style="color:var(--muted);font-size:12px;margin:4px 0 10px;">迁移演练验证 artifact migration semantics：Local-Offline export → simulated Profile import/activate → re-export → byte-for-byte roundtrip；它不是 live authority switching。</p>
    <div class="row">
      <div style="width:220px;"><label>目标 Profile</label><select id="migrateKind" >
        <option value="consensus">consensus</option>
        <option value="shared-log">shared-log</option>
      </select></div>
      <div style="flex:2;min-width:260px;"><label>迁移输出目录（必须为空或不存在）</label><input id="migrateOutDir" type="text" placeholder="/tmp/threadpass-migration-drill" /></div>
      <div style="align-self:flex-end;"><button onclick="runUiAction('deployOut', doMigrationDrill)">测试迁移</button></div>
    </div>

    <pre id="deployOut" style="margin-top:12px;"></pre>
  </section>
  </div>
  </div>
</main>
<script>
const TOKEN = ${safeToken};
document.getElementById('projectId').value = ${safeProj} || 'threadpass-bootstrap';
document.getElementById('threadId').value = ${safeThr} || '';
const latestBundles = { reconcile: null, handoff: null, fork: null };
let latestStreams = [];

function showAlert(msg, kind) {
  const el = document.getElementById('uiAlert');
  if (!msg) {
    el.className = 'alert';
    el.textContent = '';
    return;
  }
  el.className = 'alert show ' + (kind === 'ok' ? 'ok' : 'err');
  el.textContent = String(msg);
}

async function runUiAction(outId, fn) {
  showAlert('');
  try {
    await fn();
  } catch (err) {
    const msg = (err && err.message) ? err.message : String(err);
    showAlert('操作失败：' + msg, 'err');
    const outEl = document.getElementById(outId);
    if (outEl) outEl.textContent = 'ERROR: ' + msg;
  }
}

async function copyTextWithFeedback(text, btn) {
  if (navigator.clipboard) {
    await navigator.clipboard.writeText(text);
  }
  if (btn) {
    const orig = btn.textContent;
    btn.textContent = '已复制 ✓';
    setTimeout(() => { btn.textContent = orig; }, 1500);
  }
}

function padPartNum(n, total) {
  const w = Math.max(2, String(total || 1).length);
  return String(n).padStart(w, '0');
}

function downloadMarkdownFile(filename, text) {
  const blob = new Blob([text], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadBundleFull(kind) {
  const b = latestBundles[kind];
  if (!b || !b.fullMarkdown) {
    showAlert('暂无可导出的信封，请先生成 Reconcile / Handoff / Fork 包。', 'err');
    return;
  }
  downloadMarkdownFile((b.baseName || 'threadpass-bundle') + '.md', b.fullMarkdown);
}

function downloadBundleParts(kind) {
  const b = latestBundles[kind];
  if (!b || !b.parts || b.parts.length === 0) {
    showAlert('暂无可导出的分片，请先生成 Reconcile / Handoff / Fork 包。', 'err');
    return;
  }
  const base = b.baseName || 'threadpass-bundle';
  b.parts.forEach((p, idx) => {
    const fname = base + '.part' + padPartNum(p.part_index, p.total_parts) + 'of' + padPartNum(p.total_parts, p.total_parts) + '.md';
    setTimeout(() => downloadMarkdownFile(fname, p.text), idx * 120);
  });
  showAlert('已触发下载 ' + b.parts.length + ' 份分片 .md 文件', 'ok');
}

function sortAndReadFiles(fileList) {
  const files = Array.from(fileList || []).sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' })
  );
  return Promise.all(files.map(f => f.text())).then(texts => texts.join('\\n\\n'));
}

function wireDropAndFile(textareaId) {
  const ta = document.getElementById(textareaId);
  if (!ta) return;
  ta.addEventListener('dragover', (e) => {
    e.preventDefault();
    ta.classList.add('drag-over');
  });
  ta.addEventListener('dragleave', () => ta.classList.remove('drag-over'));
  ta.addEventListener('drop', async (e) => {
    e.preventDefault();
    ta.classList.remove('drag-over');
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files.length > 0) {
      ta.value = await sortAndReadFiles(files);
    }
  });
}

async function loadFileInto(textareaId, inputEl) {
  const files = inputEl && inputEl.files;
  if (files && files.length > 0) {
    document.getElementById(textareaId).value = await sortAndReadFiles(files);
    inputEl.value = '';
  }
}

async function appendFileInto(textareaId, inputEl) {
  const files = inputEl && inputEl.files;
  if (!files || files.length === 0) return;
  const ta = document.getElementById(textareaId);
  const next = await sortAndReadFiles(files);
  ta.value = ta.value.trim() ? (ta.value.trimEnd() + '\\n\\n' + next) : next;
  inputEl.value = '';
}

async function api(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-ThreadPass-Token': TOKEN },
    body: JSON.stringify(body || {})
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

function showTab(id, btn) {
  const wasActive = btn.classList.contains('active');
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  if (wasActive) return;
  document.getElementById('panel-' + id).classList.add('active');
  btn.classList.add('active');
  loadNavProjects().catch(() => {});
  refreshStatus().catch(() => {});
}

async function loadNavProjects() {
  try {
    const res = await api('/api/projects', {});
    const box = document.getElementById('navProjects');
    box.textContent = '';
    if (!res.projects || res.projects.length === 0) {
      const empty = document.createElement('div');
      empty.style.cssText = 'color:var(--mut);font-size:11px;padding:4px 2px;';
      empty.textContent = '本机尚无项目';
      box.appendChild(empty);
      return;
    }
    res.projects.forEach(function(p) {
      const b = document.createElement('button');
      b.className = 'sec';
      b.style.cssText = 'display:block;width:100%;text-align:left;margin:2px 0;padding:4px 8px;font-size:12px;';
      b.textContent = '📁 ' + p;
      b.onclick = function() { selectNavProject(p); };
      box.appendChild(b);
    });
  } catch (e) { /* read-only discovery; failure is non-fatal */ }
}

async function selectNavProject(p) {
  if (document.getElementById('projectId').value !== p) {
    // scope switch invalidates the thread selection: a same-named thread in another project
    // is a different universe — carrying the stale id would silently operate there (xaudit6 r10)
    document.getElementById('threadId').value = '';
    // same scope invalidation for a prepared out draft: the commit guard already fail-closes
    // on the project mismatch, but leaving the foreign draft text displayed misleads the
    // operator into believing it is still armed for this project (xaudit6 r15)
    if (typeof outPrepared !== 'undefined' && outPrepared && outPrepared.projectId !== p) {
      outPrepared = null;
      document.getElementById('outDraftArea').style.display = 'none';
      document.getElementById('outDraft').value = '';
    }
  }
  document.getElementById('projectId').value = p;
  const res = await api('/api/threads', { projectId: p });
  const box = document.getElementById('navThreads');
  box.textContent = '';
  (res.threads || []).forEach(function(t) {
    const b = document.createElement('button');
    b.className = 'sec';
    b.style.cssText = 'display:block;width:100%;text-align:left;margin:2px 0;padding:4px 8px;font-size:12px;';
    b.textContent = '🧵 ' + t;
    b.onclick = function() { selectNavThread(t); };
    box.appendChild(b);
  });
  if (!res.threads || res.threads.length === 0) {
    const empty = document.createElement('div');
    empty.style.cssText = 'color:var(--mut);font-size:11px;padding:4px 2px;';
    empty.textContent = '该项目尚无线程';
    box.appendChild(empty);
  }
}

async function selectNavThread(t) {
  document.getElementById('threadId').value = t;
  await refreshStatus().catch(() => {});
}

function getIds() {
  return {
    projectId: document.getElementById('projectId').value.trim(),
    threadId: document.getElementById('threadId').value.trim()
  };
}

function valOrUndef(id) {
  const el = document.getElementById(id);
  const v = el ? String(el.value || '').trim() : '';
  return v || undefined;
}

async function initThread() {
  const { projectId, threadId } = getIds();
  const summary = valOrUndef('initSummary');
  const mainStreamId = valOrUndef('initMainStream');
  const workspaceDir = valOrUndef('initWorkspace');
  const transcriptFilePath = valOrUndef('initTranscriptPath');
  const cloudProvider = valOrUndef('initCloudHost');
  const hostSessionId = valOrUndef('initHostSess');
  const machineHostname = valOrUndef('initMachine');
  const machineFingerprint = valOrUndef('initMachineFp');
  const remoteUri = valOrUndef('initRemoteUri');
  const transcriptNote = valOrUndef('initTranscriptNote');
  const upload = await readOptionalUpload('initUploadFile');
  const confirmInit = document.getElementById('initConfirm').checked;
  const summaryText = summary || 'Initialize ThreadPass Main coordination stream.';
  const authFields = confirmInit ? await prepareWebAuthChallenge(summaryText) : {};
  const res = await api('/api/init', {
    projectId,
    threadId,
    mainStreamId,
    summary,
    workspaceDir,
    transcriptFilePath,
    cloudProvider,
    hostSessionId,
    machineHostname,
    machineFingerprint,
    remoteUri,
    transcriptNote,
    ...upload,
    ...authFields
  });
  document.getElementById('threadId').value = res.thread_id;
  await refreshStatus();
  showAlert('已初始化 Thread ' + res.thread_id + ' (main=' + res.main_stream_id + ', trust=' + res.trust_tier + ')', 'ok');
}

async function refreshStatus() {
  const { projectId, threadId } = getIds();
  if (!projectId || !threadId) return;
  const st = await api('/api/status', { projectId, threadId });
  latestStreams = st.streams || [];
  const box = document.getElementById('streamsChecklist');
  box.textContent = '';
  const dl = document.getElementById('streamIdsList');
  dl.textContent = '';
  for (const s of latestStreams) {
    const sid = String(s.stream_id || '');
    const opt = document.createElement('option');
    opt.value = sid;
    dl.appendChild(opt);

    const div = document.createElement('div');
    div.className = 'stream-item';
    const label = document.createElement('label');
    label.style.color = 'var(--fg)';
    label.style.margin = '0';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.className = 'rec-src';
    cb.value = sid;
    cb.checked = !s.is_main;
    const strong = document.createElement('strong');
    strong.textContent = ' ' + sid;
    label.appendChild(cb);
    label.appendChild(strong);
    const meta = document.createElement('div');
    meta.textContent = 'anchor: ' + (s.head_anchor_id || '-') + ' | health: ' + String(s.health || '') + (s.is_main ? ' (MAIN)' : '');
    div.appendChild(label);
    div.appendChild(meta);
    box.appendChild(div);
  }
  const nav = document.getElementById('streamNav');
  if (nav) {
    nav.textContent = '';
    for (const s of latestStreams) {
      const sid = String(s.stream_id || '');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'stream-nav-item';
      const nameEl = document.createElement('span');
      nameEl.textContent = sid + (s.is_main ? ' (MAIN)' : '');
      const meta = document.createElement('span');
      meta.className = 'meta';
      meta.textContent = String(s.health || '') + ' · ' + String(s.head_anchor_id || '-');
      btn.appendChild(nameEl);
      btn.appendChild(meta);
      btn.onclick = function() {
        // overwrite consistently: fill-only-when-empty meant clicking stream B after stream A
        // left stale stream A in the inputs — the operator's latest selection is the intent
        // (小A topology review, 刺4)
        // 小A round-2 刺5: writing saveStream here silently hijacked the NEXT adoption — the
        // operator browses a stream, then saves a new AI with a fresh Source Label, and
        // saveUnified routes by the stale streamId first, dropping the label and stuffing the
        // new AI into the previously clicked stream. saveStream is deliberately EXCLUDED:
        // continuation-ingest is the rare deliberate shape; adoption is the everyday one.
        for (const id of ['outStream', 'ckptStream', 'hoStream', 'forkOrigin']) {
          const el = document.getElementById(id);
          if (el) el.value = sid;
        }
        showAlert('已选中流 ' + sid + '（填入出卡/checkpoint/续聊的 Stream 输入；入卡 Stream 不自动填——防止静默窜流）', 'ok');
      };
      nav.appendChild(btn);
    }
  }
  document.getElementById('fsckOut').textContent = JSON.stringify(st, null, 2);
}

async function copyAdoptPrompt(btn) {
  const src = document.getElementById('adoptSource').value.trim() || 'external_ai';
  const res = await api('/api/prompt/adopt-extract', { sourceLabel: src });
  await copyTextWithFeedback(res.prompt, btn);
  document.getElementById('adoptOut').textContent = res.prompt;
}

async function readOptionalUpload(inputId) {
  const el = document.getElementById(inputId);
  const file = el && el.files && el.files[0];
  if (!file) return {};
  return { uploadedTranscriptText: await file.text(), uploadedTranscriptFilename: file.name };
}

async function sha256HexBrowser(text) {
  if (!crypto.subtle) throw new Error('当前浏览器环境不支持 Web Crypto SHA-256，无法安全绑定上传 transcript');
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function exactConfirmationText(rawText) {
  return String(rawText).replace(/\\r\\n/g, '\\n').trim();
}

function reviewAuthorizationContent(rawText, challenge) {
  return new Promise((resolve) => {
    const modal = document.getElementById('reviewModal');
    const text = document.getElementById('reviewText');
    const meta = document.getElementById('reviewMeta');
    const approve = document.getElementById('reviewApprove');
    const cancel = document.getElementById('reviewCancel');
    text.textContent = exactConfirmationText(rawText);
    meta.textContent =
      '审阅完整内容后签发一次性 human_authority 授权凭证。' +
      ' SHA-256: ' + challenge.content_sha256 +
      ' | 字节数: ' + challenge.byte_length +
      ' | 校验码: ' + challenge.review_code;
    modal.style.display = 'flex';
    text.focus();
    const finish = (accepted) => {
      approve.onclick = null;
      cancel.onclick = null;
      modal.style.display = 'none';
      resolve(accepted);
    };
    approve.onclick = () => finish(true);
    cancel.onclick = () => finish(false);
  });
}

async function prepareWebAuthChallenge(rawText, purpose) {
  const ch = await api('/api/confirm/prepare', { contentText: rawText, purpose: purpose || 'authorize_instruction' });
  const ok = await reviewAuthorizationContent(rawText, ch);
  if (!ok) throw new Error('Operator declined human authorization review.');
  return { confirmChallengeId: ch.challenge_id, confirmContentSha256: ch.content_sha256 };
}

async function doHealPack() {
  const { projectId, threadId } = getIds();
  const target = valOrUndef('healTarget');
  if (!target) throw new Error('分叉修复打包必须指定出现分叉的目标流 ID');
  const r = await api('/api/reconcile/pack', {
    projectId, threadId,
    targetStreamId: target,
    healDivergence: true,
    mainGoal: valOrUndef('outGoal') || ('Heal divergent leaf heads of stream ' + target + ' into one unified continuation.'),
  });
  document.getElementById('govOut').textContent = JSON.stringify({
    envelope_id: r.envelope_id,
    manifest_hash: r.manifest_hash,
    parts: (r.parts || []).length,
    leaf_anchors: r.source_anchors,
  }, null, 2);
  const healBase = 'heal.' + (r.envelope_id || 'bundle');
  latestBundles.reconcile = { baseName: healBase, fullMarkdown: r.full_markdown, parts: r.parts || [] };
  if (document.getElementById('recPackId')) document.getElementById('recPackId').value = r.envelope_id || '';
  if (document.getElementById('saveReceiptPack')) document.getElementById('saveReceiptPack').value = r.envelope_id || '';
  renderParts('outParts', r.parts || [], healBase);
  showAlert('已生成分叉修复包 ' + r.envelope_id + '（已显示在下方导出区；外部 AI 总结完回执后，回顶部 Save 卡勾「这是 AI 合并后的回执」提交）', 'ok');
  await refreshStatus();
  return r;
}
async function doDecide() {
  const { projectId, threadId } = getIds();
  const target = valOrUndef('decideStream');
  const decision = document.getElementById('decideKind').value;
  const reason = valOrUndef('decideReason') || '';
  if (!target) throw new Error('支线结案必须指定目标流 ID');
  const authText = 'branch-lifecycle-decision:' + decision + ':' + threadId + ':' + target + ':' + reason;
  const auth = await prepareWebAuthChallenge(authText, 'authorize_instruction');
  const res = await api('/api/decide', {
    projectId, threadId, decision, targetStreamId: target, reason: reason || undefined, ...auth,
  });
  document.getElementById('govOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已标记支线结案：' + target + ' → ' + res.status, 'ok');
  await refreshStatus();
  return res;
}
async function doAbdicate() {
  const { projectId, threadId } = getIds();
  const successor = valOrUndef('abdicateTo');
  const reason = valOrUndef('abdicateReason') || '';
  if (!successor) throw new Error('切换主线必须指定新的继任流 ID');
  // 签署文本绑定 incumbent/epoch/journal-head——服务端 fail-closed 重算，漂移即拒；
  // status 接口把主线与 epoch 放在 probe.thread 下（与 /api/abdicate 同构）
  const probe = await api('/api/status', { projectId, threadId });
  const th = probe && probe.thread;
  if (!th || !th.main_stream_id) throw new Error('当前线程尚未初始化，请先初始化主线后再切换');
  const nextEpoch = Number(th.coordinator_epoch ?? 0) + 1;
  const authText = 'coordinator-abdication:' + threadId + ':' + th.main_stream_id + ':' + successor + ':' + nextEpoch + ':' + (th.journal_head_id || 'null');
  const auth = await prepareWebAuthChallenge(authText, 'authorize_instruction');
  const res = await api('/api/abdicate', {
    projectId, threadId, successorStreamId: successor, reason: reason || undefined, ...auth,
  });
  document.getElementById('govOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已将主线 Main 切换至 ' + res.successor_lineage_id + '（epoch=' + res.new_epoch + '）', 'ok');
  await refreshStatus();
  return res;
}
async function doAdopt() {
  const { projectId, threadId } = getIds();
  const rawText = document.getElementById('adoptText').value;
  const sourceLabel = valOrUndef('adoptSource') || 'external_ai_1';
  const confirm = document.getElementById('adoptConfirm').checked;
  const authFields = confirm ? await prepareWebAuthChallenge(rawText, 'accept_import') : {};
  const workspaceDir = valOrUndef('adoptWorkspace');
  const transcriptFilePath = valOrUndef('adoptTranscriptPath');
  const cloudProvider = valOrUndef('adoptCloudHost');
  const hostSessionId = valOrUndef('adoptHostSess');
  const machineHostname = valOrUndef('adoptMachine');
  const machineFingerprint = valOrUndef('adoptMachineFp');
  const remoteUri = valOrUndef('adoptRemoteUri');
  const transcriptNote = valOrUndef('adoptTranscriptNote');
  const allowForeignCanonical = Boolean(document.getElementById('adoptForeignCanonical').checked);
  const upload = await readOptionalUpload('adoptUploadFile');
  const res = await api('/api/adopt', {
    projectId, threadId, sourceLabel, rawText, allowForeignCanonical, workspaceDir, ...authFields,
    transcriptFilePath, cloudProvider, hostSessionId, machineHostname, machineFingerprint, remoteUri, transcriptNote, ...upload
  });
  document.getElementById('adoptOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已收编流 ' + res.stream_id + ' (trust=' + res.trust_tier + ')', 'ok');
  await refreshStatus();
}

function renderParts(containerId, parts, baseName) {
  const el = document.getElementById(containerId);
  el.textContent = '';
  const safeBase = baseName || 'threadpass-bundle';
  for (const p of parts) {
    const d = document.createElement('div');
    d.className = 'part-box';
    const row = document.createElement('div');
    row.className = 'row';
    row.style.marginBottom = '6px';
    const btn = document.createElement('button');
    btn.className = 'sec';
    btn.textContent = '复制 Part ' + p.part_index + '/' + p.total_parts;
    btn.onclick = () => copyTextWithFeedback(p.text, btn);
    const dlBtn = document.createElement('button');
    dlBtn.className = 'sec';
    dlBtn.textContent = '导出 Part ' + p.part_index + '/' + p.total_parts + ' .md';
    dlBtn.onclick = () => downloadMarkdownFile(
      safeBase + '.part' + padPartNum(p.part_index, p.total_parts) + 'of' + padPartNum(p.total_parts, p.total_parts) + '.md',
      p.text
    );
    const pre = document.createElement('pre');
    pre.textContent = p.text;
    row.appendChild(btn);
    row.appendChild(dlBtn);
    d.appendChild(row);
    d.appendChild(pre);
    el.appendChild(d);
  }
}

async function packReconcile() {
  const { projectId, threadId } = getIds();
  const selected = Array.from(document.querySelectorAll('.rec-src:checked')).map(c => c.value);
  const perTurnLimit = Number(document.getElementById('recLimit').value) || 24000;
  const workspaceDir = valOrUndef('recWorkspace');
  const writeAttachment = Boolean(document.getElementById('recWriteAtt').checked);
  const writePartAttachments = Boolean(document.getElementById('recWriteParts').checked);
  const recTarget = valOrUndef('recTargetStream');
  const recNewTarget = valOrUndef('recNewTargetStream');
  if (recTarget && recNewTarget) throw new Error('目标流与全新目标流互斥——二选一');
  const res = await api('/api/reconcile/pack', {
    projectId,
    threadId,
    sourceStreamIds: selected,
    mainGoal: document.getElementById('recGoal').value || undefined,
    workspaceDir,
    perTurnLimit,
    writeAttachment,
    writePartAttachments,
    targetStreamId: recTarget,
    newTargetStreamId: recNewTarget,
    allowSingleSourceAbsorb: document.getElementById('recAbsorb').checked || undefined
  });
  const baseName = 'reconcile.' + (res.envelope_id || 'bundle');
  latestBundles.reconcile = { baseName, fullMarkdown: res.full_markdown, parts: res.parts || [] };
  document.getElementById('recPackId').value = res.envelope_id || '';
  renderParts('recParts', res.parts || [], baseName);
  document.getElementById('recOut').textContent = JSON.stringify({
    envelope_id: res.envelope_id,
    manifest_hash: res.manifest_hash,
    parts: res.parts.length,
    estimated_tokens: res.estimated_tokens,
    deduplicated_sections: res.deduplicated_sections,
    folded_sections: res.folded_sections,
    attachment_path: res.attachment_path,
    part_attachment_paths: res.part_attachment_paths
  }, null, 2);
}

function reconcileAuthorizationContentClient(receiptRawText, confirmedConflictTopics, confirmAllConflicts) {
  const topics = (confirmedConflictTopics || []).map(t => t.trim()).filter(Boolean).sort();
  if (topics.length === 0 && confirmAllConflicts !== true) return receiptRawText;
  const selection = topics.length > 0 ? 'topics:' + JSON.stringify(topics) : 'all';
  return receiptRawText + '\\n\\n[threadpass-conflict-confirmations]\\n' + selection;
}

async function commitReconcile() {
  const { projectId, threadId } = getIds();
  const selected = Array.from(document.querySelectorAll('.rec-src:checked')).map(c => c.value);
  const receiptRawText = document.getElementById('recReceipt').value;
  const packEnvelopeId = valOrUndef('recPackId');
  const noConfirmConflicts = document.getElementById('recNoConfirmConflicts').checked;
  const confirmAllChecked = !noConfirmConflicts && document.getElementById('recConfirmAll').checked;
  const confirmTopicsRaw = (noConfirmConflicts || confirmAllChecked) ? '' : document.getElementById('recConfirmTopics').value.trim();
  const confirmedConflictTopics = confirmTopicsRaw
    ? confirmTopicsRaw.split(',').map(s => s.trim()).filter(Boolean)
    : undefined;
  const confirmAuthorize = document.getElementById('recConfirm').checked;
  const confirmAllConflicts = noConfirmConflicts ? false : confirmAllChecked ? true : undefined;
  const authFields = confirmAuthorize
    ? await prepareWebAuthChallenge(reconcileAuthorizationContentClient(receiptRawText, confirmedConflictTopics, confirmAllConflicts), 'accept_import')
    : {};
  const workspaceDir = valOrUndef('recCommitWorkspace') || valOrUndef('recWorkspace');
  const transcriptFilePath = valOrUndef('recTranscriptPath');
  const cloudProvider = valOrUndef('recCloudHost');
  const hostSessionId = valOrUndef('recHostSess');
  const machineHostname = valOrUndef('recMachine');
  const machineFingerprint = valOrUndef('recMachineFp');
  const remoteUri = valOrUndef('recRemoteUri');
  const transcriptNote = valOrUndef('recTranscriptNote');
  const upload = await readOptionalUpload('recUploadFile');
  const recTargetC = valOrUndef('recTargetStream');
  const recNewTargetC = valOrUndef('recNewTargetStream');
  if (recTargetC && recNewTargetC) throw new Error('目标流与全新目标流互斥——二选一');
  const res = await api('/api/reconcile/commit', {
    projectId, threadId, sourceStreamIds: selected, receiptRawText, packEnvelopeId,
    confirmedConflictTopics, confirmAllConflicts, workspaceDir, ...authFields,
    targetStreamId: recTargetC, newTargetStreamId: recNewTargetC,
    transcriptFilePath, cloudProvider, hostSessionId, machineHostname, machineFingerprint, remoteUri, transcriptNote, ...upload
  });
  document.getElementById('recOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已合并提交（anchor=' + res.anchor_id + (res.merge_target_stream_id ? '，目标流 ' + res.merge_target_stream_id : '') + '）', 'ok');
  await refreshStatus();
}

async function copyCheckpointPrompt(btn) {
  const { projectId, threadId } = getIds();
  const streamId = valOrUndef('ckptStream');
  const res = await api('/api/prompt/checkpoint', { projectId, threadId, streamId });
  document.getElementById('ckptBaseAnchor').value = res.anchor_id || '';
  if (res.pending_batch_id) {
    document.getElementById('ckptAckBatch').value = res.pending_batch_id;
    document.getElementById('ckptAckMsgs').value = (res.pending_message_ids || []).join(',');
  }
  await copyTextWithFeedback(res.prompt, btn);
  document.getElementById('hoOut').textContent = res.prompt;
}

async function doIngest() {
  const { projectId, threadId } = getIds();
  let streamId = document.getElementById('ckptStream').value.trim();
  if (!streamId) {
    const st = await api('/api/status', { projectId, threadId });
    streamId = st.thread && st.thread.main_stream_id;
  }
  const rawText = document.getElementById('ckptText').value;
  const expectedBaseAnchorId = valOrUndef('ckptBaseAnchor');
  const workspaceDir = valOrUndef('ckptWorkspace');
  const ackBatchId = valOrUndef('ckptAckBatch');
  const ackMsgsRaw = valOrUndef('ckptAckMsgs');
  const ackMessageIds = ackMsgsRaw ? ackMsgsRaw.split(',').map(s => s.trim()).filter(Boolean) : undefined;
  const confirmAuthorize = document.getElementById('ckptConfirm').checked;
  const authFields = confirmAuthorize ? await prepareWebAuthChallenge(rawText, 'accept_import') : {};
  const transcriptFilePath = valOrUndef('ckptTranscriptPath');
  const cloudProvider = valOrUndef('ckptCloudHost');
  const hostSessionId = valOrUndef('ckptHostSess');
  const machineHostname = valOrUndef('ckptMachine');
  const machineFingerprint = valOrUndef('ckptMachineFp');
  const remoteUri = valOrUndef('ckptRemoteUri');
  const transcriptNote = valOrUndef('ckptTranscriptNote');
  const upload = await readOptionalUpload('ckptUploadFile');
  const res = await api('/api/ingest', {
    projectId, threadId, streamId, rawText, expectedBaseAnchorId, workspaceDir,
    ackBatchId, ackMessageIds, hostWindowEpoch: valOrUndef('ckptHostWindowEpoch'), ...authFields,
    transcriptFilePath, cloudProvider, hostSessionId, machineHostname, machineFingerprint, remoteUri, transcriptNote, ...upload
  });
  document.getElementById('hoOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已提交检查点存档到流 ' + streamId, 'ok');
  await refreshStatus();
}

async function migrateHostWindow() {
  const { projectId, threadId } = getIds();
  const streamId = valOrUndef('hoStream');
  const hostSessionId = valOrUndef('hoMigrateHost');
  if (!hostSessionId) throw new Error('请填写迁移目标窗口的 Host Session ID');
  const desc = await api('/api/handoff/migrate/describe', { projectId, threadId, streamId, hostSessionId });
  const authFields = await prepareWebAuthChallenge(desc.confirmation_text);
  const res = await api('/api/handoff/migrate', {
    projectId, threadId, streamId, hostSessionId,
    targetHarvested: Boolean(document.getElementById('hoTargetHarvested').checked),
    goalOverride: valOrUndef('hoGoal'),
    workspaceDir: valOrUndef('hoWorkspace'),
    perTurnLimit: Number(document.getElementById('hoLimit').value) || 24000,
    writeAttachment: Boolean(document.getElementById('hoWriteAtt').checked),
    writePartAttachments: Boolean(document.getElementById('hoWriteParts').checked),
    ...authFields
  });
  const baseName = (res.stream_id || 'handoff') + '.' + (res.anchor_id || 'head');
  latestBundles.handoff = { baseName, fullMarkdown: res.full_markdown, parts: res.parts || [] };
  renderParts('hoParts', res.parts || [], baseName);
  document.getElementById('hoOut').textContent = JSON.stringify({
    stream_id: res.stream_id,
    anchor_id: res.anchor_id,
    host_window_epoch: res.host_window_epoch,
    target_previous_stream_id: res.target_previous_stream_id,
    parts: (res.parts || []).length,
  }, null, 2);
  showAlert('已迁移活跃窗口，epoch=' + res.host_window_epoch + '；旧窗口的 checkpoint 将被拒绝', 'ok');
  await refreshStatus();
}

async function packHandoff() {
  const { projectId, threadId } = getIds();
  const streamId = valOrUndef('hoStream');
  const goalOverride = valOrUndef('hoGoal');
  const workspaceDir = valOrUndef('hoWorkspace');
  const perTurnLimit = Number(document.getElementById('hoLimit').value) || 24000;
  const writeAttachment = Boolean(document.getElementById('hoWriteAtt').checked);
  const writePartAttachments = Boolean(document.getElementById('hoWriteParts').checked);
  const res = await api('/api/handoff/pack', {
    projectId, threadId, streamId, goalOverride, workspaceDir, perTurnLimit, writeAttachment, writePartAttachments
  });
  const baseName = (res.stream_id || 'handoff') + '.' + (res.anchor_id || 'head');
  latestBundles.handoff = { baseName, fullMarkdown: res.full_markdown, parts: res.parts || [] };
  renderParts('hoParts', res.parts || [], baseName);
  document.getElementById('hoOut').textContent = JSON.stringify({
    stream_id: res.stream_id,
    anchor_id: res.anchor_id,
    offered_batch_id: res.offered_batch_id,
    parts: res.parts.length,
    attachment_path: res.attachment_path,
    part_attachment_paths: res.part_attachment_paths
  }, null, 2);
}

async function doFork() {
  const { projectId, threadId } = getIds();
  const originStreamId = valOrUndef('forkOrigin');
  const sourceAnchorId = valOrUndef('forkSourceAnchor');
  let workerStreamId = valOrUndef('forkWorker');
  const workspaceDir = valOrUndef('forkWs');
  const taskBrief = document.getElementById('forkTask').value;
  const perTurnLimit = Number(document.getElementById('forkLimit').value) || 24000;
  const confirmFork = document.getElementById('forkConfirm').checked;
  const actAsMain = document.getElementById('forkActAsMain').checked;
  const writeAttachment = Boolean(document.getElementById('forkWriteAtt').checked);
  const writePartAttachments = Boolean(document.getElementById('forkWriteParts').checked);
  const requireDisasterRedundant = Boolean(document.getElementById('forkRequireDisaster').checked);
  if (!taskBrief.trim()) throw new Error('请填写子任务简述 (taskBrief)');
  const transcriptFilePath = valOrUndef('forkTranscriptPath');
  const cloudProvider = valOrUndef('forkCloudHost');
  const hostSessionId = valOrUndef('forkHostSess');
  const machineHostname = valOrUndef('forkMachine');
  const machineFingerprint = valOrUndef('forkMachineFp');
  const remoteUri = valOrUndef('forkRemoteUri');
  const transcriptNote = valOrUndef('forkTranscriptNote');
  const upload = await readOptionalUpload('forkUploadFile');
  const uploadedTranscriptSha256 = confirmFork && upload.uploadedTranscriptText !== undefined
    ? await sha256HexBrowser(upload.uploadedTranscriptText)
    : undefined;
  let operationAuthFields = {};
  if (actAsMain) {
    const desc = await api('/api/fork/describe-act-as-main', {
      projectId, threadId, originStreamId, sourceAnchorId, workerStreamId, workspaceDir, taskBrief,
      transcriptFilePath, cloudProvider, hostSessionId, machineHostname, machineFingerprint, remoteUri,
      uploadedTranscriptText: upload.uploadedTranscriptText,
      uploadedTranscriptFilename: upload.uploadedTranscriptFilename,
      transcriptNote
    });
    workerStreamId = desc.worker_stream_id;
    const operationChallenge = await prepareWebAuthChallenge(desc.authorization_text);
    operationAuthFields = {
      operationConfirmChallengeId: operationChallenge.confirmChallengeId,
      operationConfirmContentSha256: operationChallenge.confirmContentSha256,
    };
  }
  const authFields = confirmFork
    ? await prepareWebAuthChallenge(canonicalBriefAuthText({
      taskBrief: taskBrief.trim(),
      workerStreamId,
      workspaceDir,
      transcriptFilePath,
      cloudProvider,
      hostSessionId,
      machineHostname,
      machineFingerprint,
      remoteUri,
      uploadedTranscriptSha256,
      uploadedTranscriptFilename: upload.uploadedTranscriptFilename,
      transcriptNote
    }))
    : {};
  const res = await api('/api/fork', {
    projectId, threadId, originStreamId, sourceAnchorId, workerStreamId, workspaceDir, taskBrief,
    perTurnLimit, writeAttachment, writePartAttachments,
    requireDisasterRedundant, actAsMain, ...authFields, ...operationAuthFields,
    transcriptFilePath, cloudProvider, hostSessionId, machineHostname, machineFingerprint, remoteUri, transcriptNote, ...upload
  });
  const box = document.getElementById('forkPromptBox');
  box.textContent = '';
  const baseName = (res.worker_stream_id || 'fork') + '.' + (res.worker_anchor_id || 'head') + '.fork';
  const forkParts = (res.worker_prompt_parts && res.worker_prompt_parts.length > 0)
    ? res.worker_prompt_parts
    : (res.worker_prompt ? [{ part_index: 1, total_parts: 1, text: res.worker_prompt }] : []);
  latestBundles.fork = res.worker_prompt
    ? { baseName, fullMarkdown: res.worker_prompt, parts: forkParts }
    : null;
  if (forkParts.length > 0) {
    renderParts('forkPromptBox', forkParts, baseName);
  }
  document.getElementById('hoOut').textContent = JSON.stringify({
    dispatch_id: res.dispatch_id,
    worker_stream_id: res.worker_stream_id,
    worker_anchor_id: res.worker_anchor_id,
    trust_tier: res.trust_tier,
    durability_state: res.durability_state,
    release_gated: res.release_gated,
    parts: forkParts.length,
    attachment_path: res.attachment_path,
    part_attachment_paths: res.part_attachment_paths
  }, null, 2);
  showAlert('已派生子流 ' + res.worker_stream_id, 'ok');
  await refreshStatus();
}

async function doMailboxSend() {
  const { projectId, threadId } = getIds();
  const fromStreamId = document.getElementById('mbFrom').value.trim();
  const targetStreamId = document.getElementById('mbTo').value.trim();
  const text = document.getElementById('mbText').value;
  const confirmMb = document.getElementById('mbConfirm').checked;
  const authFields = confirmMb ? await prepareWebAuthChallenge(text) : {};
  const res = await api('/api/mailbox/send', {
    projectId, threadId, fromStreamId, targetStreamId, text, ...authFields
  });
  document.getElementById('hoOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已发送异步消息 ' + res.message_id, 'ok');
  await refreshStatus();
}

async function doLocate() {
  const { projectId, threadId } = getIds();
  const streamId = document.getElementById('locStream').value.trim();
  const sessionBeacon = valOrUndef('locSessionBeacon');
  const roots = document.getElementById('locRoots').value;
  const dryRun = document.getElementById('locDryRun').checked;
  const res = await api('/api/locate', { projectId, threadId, streamId, sessionBeacon, roots, dryRun });
  document.getElementById('hoOut').textContent = JSON.stringify(res, null, 2);
  showAlert(res.matches.length === 0 ? '未找到包含定位标记的会话文件' : (res.recorded ? '已登记 ' : '找到 ') + res.matches.length + ' 个会话文件', res.matches.length === 0 ? 'err' : 'ok');
  if (res.recorded) await refreshStatus();
}

async function runFsck(rebuildSqlite) {
  const { projectId, threadId } = getIds();
  const res = await api('/api/fsck', { projectId, threadId, rebuildSqlite });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
}

async function runGc() {
  const { projectId, threadId } = getIds();
  const graceRaw = document.getElementById('gcGraceMs').value.trim();
  const gracePeriodMs = graceRaw === '' ? 0 : Number(graceRaw);
  const res = await api('/api/gc', { projectId, threadId, gracePeriodMs });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
  showAlert('GC 完成 (removed=' + (res.deleted_blobs ? res.deleted_blobs.length : 0) + ')', 'ok');
}

async function doPeek() {
  const { projectId, threadId } = getIds();
  const streamId = document.getElementById('peekStream').value.trim();
  const fromEventId = valOrUndef('peekFromEvent');
  const toEventId = valOrUndef('peekToEvent');
  const res = await api('/api/peek', { projectId, threadId, streamId, fromEventId, toEventId });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
}

async function doGrep() {
  const { projectId, threadId } = getIds();
  const query = document.getElementById('grepQuery').value.trim();
  const streamId = valOrUndef('grepStream');
  const sessionBeacon = valOrUndef('grepSession');
  const maxHitsRaw = document.getElementById('grepMaxHits').value.trim();
  const maxHits = maxHitsRaw === '' ? undefined : Number(maxHitsRaw);
  const maxOutputBytesRaw = document.getElementById('grepMaxOutputBytes').value.trim();
  const maxOutputBytes = maxOutputBytesRaw === '' ? undefined : Number(maxOutputBytesRaw);
  const maxSnippetCharsRaw = document.getElementById('grepMaxSnippetChars').value.trim();
  const maxSnippetChars = maxSnippetCharsRaw === '' ? undefined : Number(maxSnippetCharsRaw);
  const cursor = valOrUndef('grepCursor');
  const res = await api('/api/grep', { projectId, threadId, query, streamId, sessionBeacon, maxHits, maxOutputBytes, maxSnippetChars, cursor });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
  if (res.next_cursor) document.getElementById('grepCursor').value = res.next_cursor;
}

async function doGrantIssue() {
  const { projectId, threadId } = getIds();
  const granteeStreamId = document.getElementById('grantGrantee').value.trim();
  const maxTotalSpawns = Number(document.getElementById('grantMaxSpawns').value);
  const issuerStreamId = document.getElementById('grantIssuer').value.trim() || undefined;
  const parentGrantId = document.getElementById('grantParent').value.trim() || undefined;
  const maxDepthRaw = document.getElementById('grantMaxDepth').value.trim();
  const maxDepth = maxDepthRaw === '' ? 0 : Number(maxDepthRaw);
  const canRedelegate = document.getElementById('grantCanRedelegate').checked;
  const grantParams = { projectId, threadId, granteeStreamId, maxTotalSpawns, issuerStreamId, parentGrantId, maxDepth, canRedelegate };
  const desc = await api('/api/grant/describe-issue', grantParams);
  const operationChallenge = await prepareWebAuthChallenge(desc.authorization_text);
  const res = await api('/api/grant/issue', {
    ...grantParams,
    operationConfirmChallengeId: operationChallenge.confirmChallengeId,
    operationConfirmContentSha256: operationChallenge.confirmContentSha256,
  });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已签发子流授权 ' + res.grant_id, 'ok');
  await refreshStatus();
}

async function doGrantRevoke() {
  const { projectId, threadId } = getIds();
  const grantId = document.getElementById('revokeGrantId').value.trim();
  const reason = document.getElementById('revokeReason').value.trim() || undefined;
  const revokeParams = { projectId, threadId, grantId, reason };
  const desc = await api('/api/grant/describe-revoke', revokeParams);
  const operationChallenge = await prepareWebAuthChallenge(desc.authorization_text);
  const res = await api('/api/grant/revoke', {
    ...revokeParams,
    operationConfirmChallengeId: operationChallenge.confirmChallengeId,
    operationConfirmContentSha256: operationChallenge.confirmContentSha256,
  });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已永久撤销授权 ' + grantId, 'ok');
  await refreshStatus();
}

async function doDeviceShow() {
  const res = await api('/api/device/show', {});
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
}

async function doDevicePin() {
  const { projectId, threadId } = getIds();
  const deviceId = document.getElementById('devPinId').value.trim();
  const publicKeySpkiB64 = document.getElementById('devPinPubkey').value.trim();
  const scopeThreadId = document.getElementById('devPinThread').value.trim() || undefined;
  const pinParams = { projectId, threadId: scopeThreadId, deviceId, publicKeySpkiB64 };
  const desc = await api('/api/device/describe-pin', pinParams);
  const operationChallenge = await prepareWebAuthChallenge(desc.authorization_text);
  const res = await api('/api/device/pin', {
    ...pinParams,
    operationConfirmChallengeId: operationChallenge.confirmChallengeId,
    operationConfirmContentSha256: operationChallenge.confirmContentSha256,
  });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已信任设备 ' + deviceId, 'ok');
}

async function doDeviceRevoke() {
  const { projectId, threadId } = getIds();
  const deviceId = document.getElementById('devRevId').value.trim();
  const status = document.getElementById('devRevStatus').value;
  const pinnedTxnIds = (document.getElementById('devRevPinnedTxns').value || '')
    .split(',').map((x) => x.trim()).filter(Boolean);
  const revokeParams = { projectId, threadId, deviceId, status, pinnedTxnIds };
  const desc = await api('/api/device/describe-revoke', revokeParams);
  const operationChallenge = await prepareWebAuthChallenge(desc.authorization_text);
  const res = await api('/api/device/revoke', {
    ...revokeParams,
    operationConfirmChallengeId: operationChallenge.confirmChallengeId,
    operationConfirmContentSha256: operationChallenge.confirmContentSha256,
  });
  document.getElementById('fsckOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已更新设备 ' + deviceId + ' 状态为 ' + status, 'ok');
}

function renderOutWorkers(containerId, workers) {
  const container = document.getElementById(containerId);
  container.textContent = '';
  for (const w of workers) {
    const div = document.createElement('div');
    div.style.cssText = 'border:1px solid var(--border);border-radius:6px;padding:8px;margin-top:8px;';
    const head = document.createElement('div');
    head.style.cssText = 'display:flex;gap:8px;align-items:center;flex-wrap:wrap;';
    const label = document.createElement('strong');
    label.textContent = (w.worker_stream_id || 'worker') + ' [' + (w.trust_tier || 'untrusted_peer') + ']';
    head.appendChild(label);
    if (w.worker_prompt) {
      const btn = document.createElement('button');
      btn.className = 'sec';
      btn.textContent = '复制任务 Prompt';
      btn.onclick = function() { navigator.clipboard.writeText(w.worker_prompt); btn.textContent = '已复制'; };
      head.appendChild(btn);
      const dl = document.createElement('button');
      dl.className = 'sec';
      dl.textContent = '下载 .md';
      dl.onclick = function() {
        const blob = new Blob([w.worker_prompt], { type: 'text/markdown' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = (w.worker_stream_id || 'worker') + '.md';
        a.click();
        URL.revokeObjectURL(a.href);
      };
      head.appendChild(dl);
    }
    div.appendChild(head);
    const meta = document.createElement('div');
    meta.style.cssText = 'font-size:12px;color:var(--muted);margin-top:4px;';
    meta.textContent = 'anchor: ' + (w.worker_anchor_id || '-') + (w.dispatch_id ? ' · dispatch: ' + w.dispatch_id : '');
    div.appendChild(meta);
    container.appendChild(div);
  }
}

function sortCanonicalValue(v) {
  if (Array.isArray(v)) return v.map(sortCanonicalValue);
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = sortCanonicalValue(v[k]);
    return out;
  }
  return v;
}
function canonicalJsonStr(v) { return JSON.stringify(sortCanonicalValue(v)); }
function canonicalBriefAuthText(brief) {
  return canonicalJsonStr({
    dispatch_brief_authorization: true,
    task_brief: brief.taskBrief,
    worker_stream_id: brief.workerStreamId || '',
    workspace_dir: brief.workspaceDir || '',
    permission_boundary: brief.permissionBoundary === undefined ? null : brief.permissionBoundary.slice().sort(),
    expected_artifacts: brief.expectedArtifacts === undefined ? null : brief.expectedArtifacts.slice().sort(),
    grant_id: brief.grantId || '',
    session_beacon: brief.sessionBeacon || '',
    account_scope: brief.accountScope || '',
    transcript_file_path: brief.transcriptFilePath || '',
    machine_hostname: brief.machineHostname || '',
    machine_fingerprint: brief.machineFingerprint || '',
    cloud_provider: brief.cloudProvider || '',
    remote_uri: brief.remoteUri || '',
    host_session_id: brief.hostSessionId || '',
    uploaded_transcript_sha256: brief.uploadedTranscriptSha256 || '',
    uploaded_transcript_filename: brief.uploadedTranscriptFilename || '',
    transcript_note: brief.transcriptNote || ''
  });
}
function addBriefRow(prefill, containerId) {
  const box = document.getElementById(containerId || 'briefRows');
  const row = document.createElement('div');
  row.className = 'brief-row';
  const del = document.createElement('button');
  del.type = 'button';
  del.className = 'brief-del';
  del.textContent = '删除';
  del.onclick = function() { row.remove(); };
  row.appendChild(del);
  const ta = document.createElement('textarea');
  ta.className = 'brief-text';
  ta.placeholder = '任务书内容（必填）';
  if (prefill && prefill.taskBrief) ta.value = prefill.taskBrief;
  row.appendChild(ta);
  const fields = document.createElement('div');
  fields.className = 'brief-fields';
  const specs = [
    ['brief-ws', '工作区目录（可选）', prefill && prefill.workspaceDir],
    ['brief-wsid', 'Worker 流 ID（可选，如 strm_f；留空自动生成）', prefill && prefill.workerStreamId],
    ['brief-pb', '权限边界（逗号分隔，可选）', prefill && prefill.permissionBoundary],
    ['brief-ea', '预期产物（逗号分隔，可选）', prefill && prefill.expectedArtifacts],
    ['brief-grant', 'Grant ID（嵌套分裂用，可选）', prefill && prefill.grantId],
    ['brief-session', 'Session beacon（可选，thp-sid-...）', prefill && prefill.sessionBeacon],
    ['brief-account', 'Account scope（可选，账号/租户域）', prefill && prefill.accountScope],
    ['brief-transcript-path', 'Transcript 文件路径（可选）', prefill && prefill.transcriptFilePath],
    ['brief-machine', '机器 hostname（可选）', prefill && prefill.machineHostname],
    ['brief-machine-fp', '机器 fingerprint（可选）', prefill && prefill.machineFingerprint],
    ['brief-cloud', 'Cloud provider（可选）', prefill && prefill.cloudProvider],
    ['brief-remote-uri', 'Remote URI（可选）', prefill && prefill.remoteUri],
    ['brief-host-session', 'Host session ID（可选）', prefill && prefill.hostSessionId],
    ['brief-upload-name', '上传 transcript 文件名（可选）', prefill && prefill.uploadedTranscriptFilename],
    ['brief-note', 'Transcript 备注（可选，绑入签名）', prefill && prefill.transcriptNote],
  ];
  for (const spec of specs) {
    const inp = document.createElement('input');
    inp.type = 'text';
    inp.className = spec[0];
    inp.placeholder = spec[1];
    if (spec[2]) inp.value = Array.isArray(spec[2]) ? spec[2].join(',') : spec[2];
    fields.appendChild(inp);
  }
  const uploadText = document.createElement('textarea');
  uploadText.className = 'brief-upload-text';
  uploadText.placeholder = '上传 transcript 内容（可选；原文仅存为 blob，签名只绑 SHA-256）';
  uploadText.rows = 2;
  if (prefill && prefill.uploadedTranscriptText) uploadText.value = prefill.uploadedTranscriptText;
  fields.appendChild(uploadText);
  const emptyLbl = document.createElement('label');
  emptyLbl.style.cssText = 'display:flex;align-items:center;gap:6px;margin-top:4px;font-size:12px;color:var(--muted);';
  const emptyCb = document.createElement('input');
  emptyCb.type = 'checkbox';
  emptyCb.className = 'brief-pb-empty';
  emptyLbl.appendChild(emptyCb);
  emptyLbl.appendChild(document.createTextNode('零权限边界（显式空集合；不勾选且留空则使用默认边界）'));
  row.appendChild(fields);
  row.appendChild(emptyLbl);
  box.appendChild(row);
}
${briefsFromRowValues.toString()}
function collectBriefRows(containerId) {
  const rows = Array.from(document.querySelectorAll('#' + (containerId || 'briefRows') + ' .brief-row'));
  const values = [];
  for (const row of rows) {
    values.push({
      taskBrief: row.querySelector('.brief-text').value,
      workspaceDir: row.querySelector('.brief-ws').value,
      workerStreamId: row.querySelector('.brief-wsid').value,
      permissionBoundary: row.querySelector('.brief-pb').value,
      permissionBoundaryEmpty: row.querySelector('.brief-pb-empty').checked,
      expectedArtifacts: row.querySelector('.brief-ea').value,
      grantId: row.querySelector('.brief-grant').value,
      sessionBeacon: row.querySelector('.brief-session').value,
      accountScope: row.querySelector('.brief-account').value,
      transcriptFilePath: row.querySelector('.brief-transcript-path').value,
      machineHostname: row.querySelector('.brief-machine').value,
      machineFingerprint: row.querySelector('.brief-machine-fp').value,
      cloudProvider: row.querySelector('.brief-cloud').value,
      remoteUri: row.querySelector('.brief-remote-uri').value,
      hostSessionId: row.querySelector('.brief-host-session').value,
      uploadedTranscriptText: row.querySelector('.brief-upload-text').value,
      uploadedTranscriptFilename: row.querySelector('.brief-upload-name').value,
      transcriptNote: row.querySelector('.brief-note').value,
    });
  }
  return briefsFromRowValues(values);
}

const OUT_SHAPE_HINTS = {
  handoff: '续聊交接：把当前主线（或指定流）的最新进度打包，贴给新窗口无缝续聊。',
  migrate: '迁移窗口：交接给新宿主窗口，并停用旧窗口的后续写入（需签名确认）。',
  dispatch: '拆分派活：从主线（或指定流）拆出多条独立子任务支线。',
  merge: '合并汇总：把多条流汇成 1 条目标流（默认合进 Main，也可合进指定流或新建流）。不勾选直接拼合 = 打包给 AI 整合；勾选 = 直接并集后签名落账。',
  compound: '一键汇总再拆分：先把多条流直接合并，再马上基于结果拆出新子任务（两步签名，只绑一份确认）。',
};
function onOutShapeChange() {
  const shape = document.getElementById('outShape').value;
  document.querySelectorAll('[data-shapes]').forEach(function(el) {
    const shapes = el.getAttribute('data-shapes').split(' ');
    const visible = shapes.indexOf(shape) >= 0;
    el.style.display = visible ? '' : 'none';
    if (!visible) {
      // hidden inputs must not silently participate — clear scalar values so stale
      // content can never leak into another shape's execution. brief rows are heavy
      // structured input: they are excluded from execution by the shape router instead
      // of being destroyed, but they are never read outside dispatch/compound.
      el.querySelectorAll('input[type=text], input[type=number]').forEach(function(inp) { inp.value = inp.defaultValue || ''; });
      el.querySelectorAll('input[type=checkbox]').forEach(function(inp) { inp.checked = inp.defaultChecked; });
    }
  });
  document.getElementById('outShapeHint').textContent = OUT_SHAPE_HINTS[shape] || '';
  // a prepared draft belongs to whatever shape generated it; switching shapes invalidates it
  if (outPrepared) {
    outPrepared = null;
    document.getElementById('outDraftArea').style.display = 'none';
    document.getElementById('outDraft').value = '';
  }
}

async function doOut() {
  const { projectId, threadId } = getIds();
  const shape = document.getElementById('outShape').value;
  // declarative shape routing: only the rendered shape's inputs are read — hidden inputs
  // are cleared on switch and never participate (defense-in-depth server guards unchanged)
  const goal = valOrUndef('outGoal');
  const adv = {
    perTurnLimit: Number(document.getElementById('outLimit').value) || 24000,
    writeAttachment: Boolean(document.getElementById('outWriteAtt').checked),
    writePartAttachments: Boolean(document.getElementById('outWriteParts').checked),
  };
  const ws = valOrUndef('outWorkspace');
  if (ws) adv.workspaceDir = ws;

  if (shape === 'handoff' || shape === 'migrate') {
    const body = { projectId: projectId, threadId: threadId, ...adv };
    const streamId = valOrUndef('outStream');
    if (streamId) body.streamId = streamId;
    if (goal) body.goal = goal;
    if (shape === 'migrate') {
      const hostSessionId = valOrUndef('outHostSess');
      if (!hostSessionId) throw new Error('迁移模式：必须填写新宿主窗口 ID');
      const desc = await api('/api/handoff/migrate/describe', { projectId: projectId, threadId: threadId, streamId: streamId, hostSessionId: hostSessionId });
      const authFields = await prepareWebAuthChallenge(desc.confirmation_text);
      body.migrateToHostSessionId = hostSessionId;
      Object.assign(body, authFields);
      if (document.getElementById('outTargetHarvested').checked) body.targetHarvested = true;
    }
    const res = await api('/api/out', body);
    renderOutResult(res, shape === 'migrate' ? '迁移交棒' : '续聊交棒');
    return;
  }

  if (shape === 'dispatch') {
    const rows = collectBriefRows();
    if (rows.length === 0) throw new Error('派发子任务模式：至少需要填写一份任务书');
    const confirmBriefs = Boolean(document.getElementById('outConfirmBriefs').checked);
    const briefs = [];
    for (const b of rows) {
      const brief = b;
      if (!brief.workspaceDir && ws) brief.workspaceDir = ws;
      if (confirmBriefs) {
        const authBrief = Object.assign({}, brief);
        if (authBrief.uploadedTranscriptText !== undefined) {
          authBrief.uploadedTranscriptSha256 = await sha256HexBrowser(authBrief.uploadedTranscriptText);
        }
        const auth = await prepareWebAuthChallenge(canonicalBriefAuthText(authBrief));
        Object.assign(brief, auth);
      }
      briefs.push(brief);
    }
    const body = { projectId: projectId, threadId: threadId, briefs: briefs, ...adv };
    const streamId = valOrUndef('outStream');
    if (streamId) body.streamId = streamId;
    if (document.getElementById('outRequireDR').checked) body.requireDisasterRedundant = true;
    const res = await api('/api/out', body);
    renderOutResult(res, '分裂 fan-out');
    return;
  }

  if (shape === 'merge' || shape === 'compound') {
    const sources = (valOrUndef('outSources') || '').split(',').map(function(x){return x.trim();}).filter(Boolean);
    if (sources.length === 0) throw new Error((shape === 'merge' ? '合并' : '合并并派发') + '模式：必须填写合并来源流');
    const absorb = Boolean(document.getElementById('outAbsorb').checked);
    if (shape === 'merge') {
      const mechanical = Boolean(document.getElementById('outMechanical').checked);
      if (sources.length > 1 && absorb) {
        throw new Error('多条来源流合并时不需要勾选「单条吸收（absorb）」，请取消勾选');
      }
      if (!mechanical) {
        // external-synthesis merge pack — single shot via /api/out
        if (sources.length < 2 && !absorb) throw new Error('只有 1 条来源流时，请勾选「单条吸收（absorb）」明确确认，或再补充 1 条来源流');
        const tgt = readOutTargetInputs();
        const body = { projectId: projectId, threadId: threadId, sourceStreamIds: sources, ...adv };
        if (goal) body.goal = goal;
        if (absorb) body.allowSingleSourceAbsorb = true;
        if (tgt.targetStreamId) body.targetStreamId = tgt.targetStreamId;
        if (tgt.newTargetStreamId) body.newTargetStreamId = tgt.newTargetStreamId;
        const res = await api('/api/out', body);
        renderOutResult(res, '合并信封（外部合成）');
        return;
      }
      // mechanical merge — falls through to the relay two-step below with zero briefs
    }
    // relay two-step (mechanical merge or compound gesture)
    if (sources.length < 2 && !(shape === 'merge' && absorb)) {
      throw new Error(shape === 'merge'
        ? '只有 1 条来源流时，请勾选「单条吸收（absorb）」明确确认，或再补充 1 条来源流'
        : '一键汇总再拆分至少需要 2 条来源流（单条直接合并请切到「合并汇总」并勾选「单条吸收」）');
    }
    let briefs = [];
    if (shape === 'compound') {
      const rows = collectBriefRows();
      if (rows.length === 0) throw new Error('合并并派发模式：至少需要一份下游任务书；仅合并请改选「合并」模式');
      briefs = rows.map(function(b) { const c = Object.assign({}, b); if (!c.workspaceDir && ws) c.workspaceDir = ws; return c; });
    }
    const tgtRelay = readOutTargetInputs();
    const prep = await api('/api/relay/prepare', {
      projectId, threadId,
      sourceStreamIds: sources,
      briefs,
      mainGoal: goal,
      workspaceDir: ws,
      perTurnLimit: adv.perTurnLimit,
      writeAttachment: adv.writeAttachment,
      writePartAttachments: adv.writePartAttachments,
      ...(shape === 'merge' && absorb ? { allowSingleSourceAbsorb: true } : {}),
      ...(tgtRelay.targetStreamId ? { targetStreamId: tgtRelay.targetStreamId } : {}),
      ...(tgtRelay.newTargetStreamId ? { newTargetStreamId: tgtRelay.newTargetStreamId } : {}),
    });
    outPrepared = { res: prep, briefs: briefs, mainGoal: goal, projectId: projectId, threadId: threadId, shape: shape, target: tgtRelay, options: {
      requireDisasterRedundant: Boolean(document.getElementById('outRequireDR').checked),
      workspaceDir: ws,
      perTurnLimit: adv.perTurnLimit,
      writeAttachment: adv.writeAttachment,
      writePartAttachments: adv.writePartAttachments,
    } };
    document.getElementById('outDraft').value = prep.receipt_draft || '';
    const cdiv = document.getElementById('outMergeConflicts');
    cdiv.textContent = '';
    const span = document.createElement('span');
    span.style.color = 'var(--muted)';
    span.textContent = '自动汇总不做语义冲突裁决，点击下方按钮确认后生效。';
    cdiv.appendChild(span);
    document.getElementById('outDraftArea').style.display = 'block';
    document.getElementById('outOut').textContent = JSON.stringify({
      commit_txn_id: prep.commit_txn_id,
      envelope_id: prep.pack && prep.pack.envelope_id,
      source_stream_ids: prep.source_stream_ids,
      signing_content_sha256: prep.signing_content_sha256,
    }, null, 2);
    const mergeTargetLabel = valOrUndef('outNewTargetStream') || valOrUndef('outTargetStream') || 'Main';
    const shapeHint = briefs.length > 0 ? ('多→多：合并进 ' + mergeTargetLabel + ' 并派发 ' + briefs.length + ' 个子任务') : ('多→单 纯合并：仅合并进 ' + mergeTargetLabel + '（merge 终态）');
    document.getElementById('outMergeShape').textContent = '当前模式：' + shapeHint + '（草稿按内容自动生成，确认时按原样校验）';
    showAlert('合并草稿已生成（' + shapeHint + '），请审阅后点 ② 确认执行', 'ok');
    await refreshStatus();
    return;
  }

  throw new Error('不支持的操作模式：' + shape);
}

function renderOutResult(res, shapeLabel) {
  const shape = res.shape || 'unknown';
  const payload = res.result || res;
  if (payload.parts) {
    const baseName = (payload.stream_id || 'out') + '.' + (payload.anchor_id || payload.envelope_id || 'head');
    renderParts('outParts', payload.parts, baseName);
  }
  if (payload.workers) {
    renderOutWorkers('outParts', payload.workers);
  }
  document.getElementById('outOut').textContent = JSON.stringify(payload, null, 2).slice(0, 6000);
  const shapeNames = { handoff: '续聊交棒', merge: '合并信封', dispatch: '分裂 fan-out' };
  showAlert('已执行：' + shapeLabel + '（' + (shapeNames[shape] || shape) + '）', 'ok');
  refreshStatus();
}

async function doSave() {
  const { projectId, threadId } = getIds();
  const files = Array.from(document.getElementById('saveFiles').files || []);
  let rawText = document.getElementById('saveText').value;
  const isReceipt = Boolean(document.getElementById('saveIsReceipt').checked);
  const independent = Boolean(document.getElementById('saveIndependent').checked);
  if (files.length > 0 && !isReceipt && !independent) {
    if (rawText.trim()) throw new Error('粘贴文本与文件输入互斥——同时提供时文本会被静默丢弃；请清空文本框或文件选择');
    // 多文件按文件名自然序拼接为单 AI 分片 transcript（spec prompt-handoff §113 明文：
    // save 多选文件用于单 AI 分片拼接）——多 AI 独立来源请勾「每个文件作为独立来源」
    rawText = await sortAndReadFiles(files);
  }


  // 合并回执路由：粘贴的回执文本直接走 reconcile commit（多到单 智力合成的收尾）。仪式不省略。
  if (isReceipt) {
    if (files.length > 1) throw new Error('回执模式：一次只能选一个回执文件（或粘贴全文到文本框）');
    if (independent) throw new Error('回执模式与多收编模式互斥——两者只能勾选一个');
    if (valOrUndef('saveStream') || valOrUndef('saveSource') || valOrUndef('saveHostSess') || valOrUndef('saveBaseAnchor') || document.getElementById('saveForeignCanonical').checked) throw new Error('合并回执模式不使用 Stream / Source / Host / Base-Anchor 字段，请先清空这些字段再提交');
    // 小A round-2 尾项: receipt files are legal input — read the chosen file as the receipt
    // text instead of forcing copy-paste; the textarea remains the paste path.
    let receiptText = document.getElementById('saveText').value;
    if (files.length === 1) {
      if (receiptText.trim()) throw new Error('合并回执模式：上传文件和粘贴文本只能二选一，请清空其中一项');
      receiptText = await files[0].text();
    }
    if (!receiptText.trim()) throw new Error('回执模式：请把合并回执全文粘贴到文本框或选择回执文件');
    const packEnvelopeId = valOrUndef('saveReceiptPack');
    if (!packEnvelopeId) throw new Error('回执模式：必须填写合并信封 ID（env_...）——漂移核验以信封为准');
    const receiptSources = (valOrUndef('saveReceiptSources') || '').split(',').map(function(x){return x.trim();}).filter(Boolean);
    // 小A round-2 尾项: sources are optional — the commit resolves them from the pack
    // manifest (drift-checked). The field remains as an explicit-shape override.
    if (receiptSources.length === 0) { /* resolved from pack server-side */ }
    const receiptTopicsRaw = (valOrUndef('saveReceiptTopics') || '').split(',').map(function(x){return x.trim();}).filter(Boolean);
    const receiptConfirmAll = document.getElementById('saveReceiptConfirmAll').checked;
    if (receiptTopicsRaw.length > 0 && receiptConfirmAll) throw new Error('确认的冲突主题与「确认全部冲突」互斥——二选一');
    const receiptTopics = receiptTopicsRaw.length > 0 ? receiptTopicsRaw : undefined;
    const receiptAllConflicts = receiptConfirmAll ? true : undefined;
    const receiptAuth = document.getElementById('saveConfirm').checked
      ? await prepareWebAuthChallenge(reconcileAuthorizationContentClient(receiptText, receiptTopics, receiptAllConflicts), 'accept_import')
      : {};
    const rres = await api('/api/reconcile/commit', {
      projectId, threadId,
      packEnvelopeId,
      sourceStreamIds: receiptSources,
      receiptRawText: receiptText,
      confirmedConflictTopics: receiptTopics,
      confirmAllConflicts: receiptAllConflicts,
      ...receiptAuth,
    });
    document.getElementById('saveOut').textContent = JSON.stringify(rres, null, 2).slice(0, 6000);
    showAlert('合并回执已确认落账（多到单 合成收尾完成）', 'ok');
    await refreshStatus();
    return;
  }

  // 多收编路由：每个文件作为独立来源逐份收编（入N）
  if (independent) {
    if (files.length === 0) throw new Error('多收编模式：请至少选择一个文件');
    if (document.getElementById('saveText').value.trim()) throw new Error('多收编模式与粘贴文本互斥——每文件独立收编，文本框内容会被静默忽略；请清空文本框');
    if (valOrUndef('saveStream') || valOrUndef('saveSource') || valOrUndef('saveHostSess') || valOrUndef('saveBaseAnchor') || valOrUndef('saveReceiptPack') || valOrUndef('saveReceiptSources') || valOrUndef('saveReceiptTopics') || document.getElementById('saveReceiptConfirmAll').checked || document.getElementById('saveForeignCanonical').checked || document.getElementById('saveConfirm').checked) throw new Error('批量导入模式不使用 Stream / Source / Host / Base-Anchor / 信封字段，请先清空；同时批量导入暂不支持逐条本人授权确认，如需签名授权请取消勾选后逐份单条导入');
    // 原子批量收编（spec §4.6）：一次服务端调用单事务提交——任一失败全部零写入，
    // 不再有逐个 fetch 落半成品的窗口（小A review 刺2）
    const batchItems = [];
    let skippedEmpty = 0;
    const usedLabels = new Set();
    const renames = [];
    for (const f of files) {
      const text = await f.text();
      if (!text.trim()) { skippedEmpty += 1; continue; }
      // 小A round-2 刺4: naive sanitization collides on non-ASCII names (千问.md/豆包.md both
      // become underscores) — auto-uniquify within the batch and REPORT renames explicitly;
      // silent collision failure was dead-on-arrival UX, silent renaming would be shape swallowing.
      let label = f.name.replace(/\\.(md|json|txt)$/i, '').replace(/[^a-z0-9_]/gi, '_').replace(/_+/g, '_').replace(/^_|_$/g, '').slice(0, 40) || 'ai_src';
      if (usedLabels.has(label)) {
        let n = 2;
        while (usedLabels.has(label + '_' + n)) n += 1;
        const uniquified = label + '_' + n;
        renames.push(f.name + ' → ' + uniquified);
        label = uniquified;
      }
      usedLabels.add(label);
      batchItems.push({ source_label: label, raw_text: text });
    }
    if (batchItems.length === 0) throw new Error('多收编模式：所选文件全部为空（' + skippedEmpty + ' 个空文件）');
    const batchRes = await api('/api/save-batch', { projectId: projectId, threadId: threadId, items: batchItems });
    const results = batchRes.items || [];
    document.getElementById('saveOut').textContent = JSON.stringify(results, null, 2).slice(0, 6000);
    const notes = [];
    if (renames.length > 0) notes.push('重名自动改名：' + renames.join('；'));
    if (skippedEmpty > 0) notes.push('跳过 ' + skippedEmpty + ' 个空文件');
    showAlert('多收编完成（原子）：' + results.length + '/' + files.length + ' 个文件已存入' + (notes.length ? '（' + notes.join('；') + '）' : '') + '——可去「出」卡填写这些流进行合并', 'ok');
    await refreshStatus();
    return;
  }

  // 默认路由的回执字段守卫：信封/来源流输入只在回执模式被读取，未勾选回执时填写它们
  // 会被静默吞没（且回执文本会被误存为普通流——错误形状执行）（xaudit5 r10）
  if (valOrUndef('saveReceiptPack') || valOrUndef('saveReceiptSources') || valOrUndef('saveReceiptTopics') || document.getElementById('saveReceiptConfirmAll').checked) throw new Error('合并信封 ID/来源流字段仅在勾选「这是合并回执」后才有意义——当前模式下它们会被静默忽略；请勾选回执模式或清空这两个字段');
  if (!rawText.trim()) throw new Error('请选择文件或粘贴文本');
  const confirmSave = document.getElementById('saveConfirm').checked;
  const authFields = confirmSave ? await prepareWebAuthChallenge(rawText, 'accept_import') : {};
  const res = await api('/api/save', {
    projectId, threadId, rawText,
    streamId: valOrUndef('saveStream'),
    sourceLabel: valOrUndef('saveSource'),
    hostSessionId: valOrUndef('saveHostSess'),
    expectedBaseAnchorId: valOrUndef('saveBaseAnchor'),
    allowForeignCanonical: Boolean(document.getElementById('saveForeignCanonical').checked) || undefined,
    ...authFields,
  });
  document.getElementById('saveOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已存入（' + res.route + ' → ' + res.stream_id + '）：' + res.route_reason, 'ok');
  await refreshStatus();
}

async function doSaveFromHost() {
  const { projectId, threadId } = getIds();
  const streamId = valOrUndef('saveHostStream');
  if (!streamId) throw new Error('从宿主拉取需要指定 Stream ID');
  if (document.getElementById('saveText').value.trim()) throw new Error('从本机日志拉取不会读取粘贴文本框里的内容，请先清空文本框或改点「存入」');
  if ((document.getElementById('saveFiles').files || []).length > 0) throw new Error('从本机日志拉取不会读取已选文件，请先清空文件选择或改点「存入」');
  if (document.getElementById('saveIsReceipt').checked) throw new Error('从本机日志拉取与「这是合并回执」互斥，请先取消勾选合并回执');
  if (document.getElementById('saveIndependent').checked) throw new Error('从本机日志拉取与「每个文件作为独立来源」互斥，请先取消勾选');
  const res = await api('/api/save', {
    projectId, threadId,
    fromHost: true,
    streamId,
    host: document.getElementById('saveHostProduct').value || undefined,
    roots: valOrUndef('saveHostRoots'),
    maxEvents: Number(document.getElementById('saveHostMaxEvents')?.value) || 1,
  });
  document.getElementById('saveOut').textContent = JSON.stringify(res, null, 2);
  showAlert(res.locate_run ? '已自动 locate 并 harvest 入库' : '已有验证定位符，直接 harvest 增量入库', 'ok');
  await refreshStatus();
}

let bpFileCache = [];
function bpSyncLabels() {
  bpFileCache = Array.from(document.getElementById('bpFiles').files || []);
  const rows = document.getElementById('bpLabelRows');
  rows.textContent = '';
  bpFileCache.forEach((f, i) => {
    const div = document.createElement('div');
    div.className = 'row';
    div.style.marginTop = '4px';
    const label = document.createElement('label');
    label.textContent = '来源 ' + (i + 1) + ' (' + f.name + ') 的 source_label';
    const input = document.createElement('input');
    input.type = 'text';
    input.id = 'bpLabel' + i;
    input.value = f.name.replace(/\\.(md|json|txt)$/i, '').replace(/[^a-z0-9_]/gi, '_').slice(0, 40) || ('ai_' + (i + 1));
    div.appendChild(label);
    div.appendChild(input);
    rows.appendChild(div);
  });
}

async function doBatchPack() {
  const { projectId, threadId } = getIds();
  if (bpFileCache.length === 0) throw new Error('请先选择批量文件');
  const items = [];
  for (let i = 0; i < bpFileCache.length; i++) {
    items.push({
      source_label: document.getElementById('bpLabel' + i).value.trim(),
      raw_text: await bpFileCache[i].text(),
    });
  }
  const res = await api('/api/reconcile/batch-pack', {
    projectId, threadId, items,
    mainGoal: valOrUndef('bpGoal'),
    perTurnLimit: Number(document.getElementById('recLimit').value) || undefined,
    writeAttachment: Boolean(document.getElementById('bpWriteAtt').checked),
    writePartAttachments: Boolean(document.getElementById('bpWriteParts').checked),
  });
  const baseName = 'batchpack.' + (res.pack.envelope_id || 'pack');
  latestBundles.reconcile = { baseName, fullMarkdown: res.pack.full_markdown, parts: res.pack.parts || [] };
  renderParts('recParts', res.pack.parts || [], baseName);
  document.getElementById('recPackId').value = res.pack.envelope_id || '';
  document.getElementById('recOut').textContent = JSON.stringify({
    items: res.items,
    envelope_id: res.pack.envelope_id,
    parts: (res.pack.parts || []).length,
  }, null, 2);
  showAlert('批量收编 ' + res.items.length + ' 个来源并生成合并信封', 'ok');
  await refreshStatus();
}

let outPrepared = null;
function readOutTargetInputs() {
  const t = valOrUndef('outTargetStream');
  const n = valOrUndef('outNewTargetStream');
  if (t && n) throw new Error('合并目标流与全新目标流互斥——二选一或都留空（默认 Main）');
  return { targetStreamId: t, newTargetStreamId: n };
}

async function doOutCommit() {
  const { projectId, threadId } = getIds();
  if (!outPrepared) throw new Error('请先点击 ① 生成合并草稿');
  if (projectId !== outPrepared.projectId || threadId !== outPrepared.threadId) {
    throw new Error('项目/线程在生成草稿后被切换——草稿属于 ' + outPrepared.projectId + '/' + outPrepared.threadId + '；请切回或重新生成草稿');
  }
  // stale-input guard: the draft and the ceremony bind the briefs/sources/goal frozen at
  // prepare time. if the operator edited any of them afterwards, committing would silently
  // execute the OLD plan while the screen shows the NEW one — fail closed and demand re-prepare.
  const nowSources = (valOrUndef('outSources') || '').split(',').map(function(x){return x.trim();}).filter(Boolean);
  if (JSON.stringify(nowSources) !== JSON.stringify(outPrepared.res.source_stream_ids || [])) {
    throw new Error('来源流在生成草稿后被修改——确认将执行旧草稿而非屏幕上的新输入；请重新点击 ① 生成合并草稿');
  }
  if ((valOrUndef('outGoal') || undefined) !== (outPrepared.mainGoal || undefined)) {
    throw new Error('下游任务目标在生成草稿后被修改——确认将执行旧草稿；请重新点击 ① 生成合并草稿');
  }
  const nowTgt = readOutTargetInputs();
  if (JSON.stringify(nowTgt) !== JSON.stringify(outPrepared.target || { targetStreamId: undefined, newTargetStreamId: undefined })) {
    throw new Error('合并目标在生成草稿后被修改——确认将执行旧草稿（合进旧目标）而非屏幕上的新目标；请重新点击 ① 生成合并草稿');
  }
  if (outPrepared.shape === 'compound') {
    // brief rows participate only in the compound shape; in merge shape they are hidden and
    // inert by design, so comparing them would false-positive-lock the commit behind rows
    // the operator cannot even see (xaudit5 r1)
    let nowBriefs;
    try { nowBriefs = collectBriefRows(); } catch (e) { throw new Error('任务书行已变化且无效——请重新点击 ① 生成合并草稿'); }
    const topWsNow = valOrUndef('outWorkspace');
    for (const nb of nowBriefs) { if (!nb.workspaceDir && topWsNow) nb.workspaceDir = topWsNow; }
    const stripWs = function(b){ const c = Object.assign({}, b); delete c.confirmChallengeId; delete c.confirmContentSha256; return c; };
    if (JSON.stringify(nowBriefs.map(stripWs)) !== JSON.stringify((outPrepared.briefs || []).map(stripWs))) {
      throw new Error('任务书在生成草稿后被修改——确认将执行旧草稿而非屏幕上的新内容；请重新点击 ① 生成合并草稿');
    }
  }
  const nowOptions = {
    requireDisasterRedundant: Boolean(document.getElementById('outRequireDR').checked),
    workspaceDir: valOrUndef('outWorkspace'),
    perTurnLimit: Number(document.getElementById('outLimit').value) || undefined,
    writeAttachment: Boolean(document.getElementById('outWriteAtt').checked),
    writePartAttachments: Boolean(document.getElementById('outWriteParts').checked),
  };
  if (JSON.stringify(nowOptions) !== JSON.stringify(outPrepared.options)) {
    throw new Error('执行选项（灾备开关/Workspace/预算/附件）在生成草稿后被修改——确认将按旧草稿执行而非屏幕上的新选项；请重新点击 ① 生成合并草稿');
  }
  const res0 = outPrepared.res;
  const receiptRawText = res0.receipt_draft;
  const authFields = await prepareWebAuthChallenge(receiptRawText, 'accept_import');
  const res = await api('/api/relay/commit', {
    projectId, threadId,
    packEnvelopeId: res0.pack && res0.pack.envelope_id,
    sourceStreamIds: res0.source_stream_ids,
    receiptRawText: receiptRawText,
    mainGoal: outPrepared.mainGoal,
    briefs: outPrepared.briefs,
    ...(outPrepared.target && outPrepared.target.targetStreamId ? { targetStreamId: outPrepared.target.targetStreamId } : {}),
    ...(outPrepared.target && outPrepared.target.newTargetStreamId ? { newTargetStreamId: outPrepared.target.newTargetStreamId } : {}),
    requireDisasterRedundant: outPrepared.options.requireDisasterRedundant,
    workspaceDir: outPrepared.options.workspaceDir,
    perTurnLimit: outPrepared.options.perTurnLimit,
    writeAttachment: outPrepared.options.writeAttachment,
    writePartAttachments: outPrepared.options.writePartAttachments,
    ...authFields,
  });
  outPrepared = null;
  document.getElementById('outDraftArea').style.display = 'none';
  document.getElementById('outOut').textContent = JSON.stringify(res, null, 2).slice(0, 6000);
  const fanout = res.fanout || {};
  const workers = fanout.workers || [];
  if (workers.length > 0) {
    renderOutWorkers('outParts', workers);
  }
  const doneTargetLabel = valOrUndef('outNewTargetStream') || valOrUndef('outTargetStream') || 'Main';
  showAlert(res.fanout ? ('已完成：合并进 ' + doneTargetLabel + ' 已保存，并派发 ' + workers.length + ' 个子任务') : ('已完成：多流已合并进 ' + doneTargetLabel + '（merge 终态）'), 'ok');
  await refreshStatus();
}

async function unifiedHandoff() {
  const hostSessionId = valOrUndef('hoMigrateHost');
  if (hostSessionId) {
    await migrateHostWindow();
  } else {
    await packHandoff();
  }
}

async function doLifecycleObserve() {
  const { projectId, threadId } = getIds();
  const evidenceRaw = document.getElementById('lcEvidence').value.trim();
  let evidence;
  if (evidenceRaw) {
    evidence = JSON.parse(evidenceRaw);
  }
  const res = await api('/api/lifecycle/observe', {
    projectId, threadId,
    streamId: document.getElementById('lcStream').value.trim(),
    state: document.getElementById('lcState').value,
    source: document.getElementById('lcSource').value.trim() || undefined,
    evidence,
  });
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已记录生命周期观测 ' + res.state, 'ok');
}

async function doLifecycleStatus() {
  const { projectId, threadId } = getIds();
  const res = await api('/api/lifecycle/status', {
    projectId, threadId,
    streamId: document.getElementById('lcStream').value.trim(),
  });
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
}

async function doRecoverStream() {
  const { projectId, threadId } = getIds();
  const res = await api('/api/recover', {
    projectId, threadId,
    streamId: document.getElementById('recStream').value.trim(),
    recoveryStreamId: document.getElementById('recRecoveryStream').value.trim() || undefined,
    sourceAnchorId: document.getElementById('recSourceAnchor').value.trim() || undefined,
    reason: document.getElementById('recReason').value.trim() || undefined,
  });
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
  showAlert('已创建恢复分支 ' + res.recovery_stream_id, 'ok');
  await refreshStatus();
}

async function doHarvest() {
  const { projectId, threadId } = getIds();
  const res = await api('/api/harvest', {
    projectId, threadId,
    streamId: document.getElementById('hvStream').value.trim(),
    host: document.getElementById('hvHost').value || undefined,
    roots: document.getElementById('hvRoots').value.trim() || undefined,
    maxEvents: Number(document.getElementById('hvMaxEvents').value) || undefined,
  });
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
  showAlert('采集完成', 'ok');
  await refreshStatus();
}

async function doHostList() {
  const res = await api('/api/host/list', {});
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
}

async function doHostProbe() {
  const product = document.getElementById('hostProduct').value || undefined;
  const res = await api('/api/host/probe', { product });
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
}

async function doHostRoute() {
  const product = document.getElementById('hostProduct').value || undefined;
  const res = await api('/api/host/route', { product });
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
}

function nativeResumeParams() {
  const { projectId, threadId } = getIds();
  return {
    projectId, threadId,
    streamId: document.getElementById('nrStream').value.trim(),
    anchorId: document.getElementById('nrAnchor').value.trim(),
    targetPath: document.getElementById('nrTarget').value.trim(),
    writeText: document.getElementById('nrWriteText').value,
    hostVersionFingerprint: document.getElementById('nrFingerprint').value.trim(),
  };
}

async function doNativeResumePlan() {
  const res = await api('/api/native-resume/describe', nativeResumeParams());
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
}

async function doNativeResumeWrite() {
  const params = nativeResumeParams();
  const desc = await api('/api/native-resume/describe', params);
  const operationChallenge = await prepareWebAuthChallenge(desc.operation_text);
  const res = await api('/api/native-resume/write', {
    ...params,
    operationConfirmChallengeId: operationChallenge.confirmChallengeId,
    operationConfirmContentSha256: operationChallenge.confirmContentSha256,
  });
  document.getElementById('lcOut').textContent = JSON.stringify(res, null, 2);
  showAlert('写回结果: ' + res.outcome, res.outcome === 'written' ? 'ok' : 'err');
}

function writeDeployOutput(res) {
  document.getElementById('deployOut').textContent = JSON.stringify(res, null, 2);
}

function renderKeyValueBox(id, title, rows) {
  const box = document.getElementById(id);
  if (!box) return;
  box.style.display = 'block';
  box.textContent = '';
  const heading = document.createElement('strong');
  heading.textContent = title;
  box.appendChild(heading);
  for (const row of rows) {
    const div = document.createElement('div');
    div.style.marginTop = '5px';
    div.style.fontSize = '12px';
    div.style.color = 'var(--fg)';
    div.textContent = row[0] + ': ' + row[1];
    box.appendChild(div);
  }
}

function deployIds() {
  const ids = getIds();
  if (!ids.projectId || !ids.threadId) throw new Error('请先填写 Project ID 和 Thread ID');
  return ids;
}

function renderProfileSummary(res) {
  if (!res || !res.profile) return;
  renderKeyValueBox('profileSummary', '当前部署 Profile', [
    ['profile', String(res.profile)],
    ['backend', String(res.backend || '-')],
    ['updated_at', String(res.updated_at || '-')],
    ['last_mirror', res.last_mirror ? JSON.stringify(res.last_mirror) : '(none)'],
    ['honesty_notice', String(res.honesty_notice || 'alternative backends are simulations unless explicitly marked otherwise')],
  ]);
}

async function doProfileList() {
  const res = await api('/api/profile/list', {});
  writeDeployOutput(res);
}

async function doProfileStatus() {
  const { projectId, threadId } = deployIds();
  const res = await api('/api/profile/status', { projectId, threadId });
  writeDeployOutput(res);
  renderProfileSummary(res);
}

async function doProfileSet() {
  const { projectId, threadId } = deployIds();
  const res = await api('/api/profile/set', {
    projectId, threadId,
    profile: document.getElementById('profileKind').value,
  });
  writeDeployOutput(res);
  renderProfileSummary(res);
  showAlert('已设置部署 Profile；请注意模拟后端边界。', 'ok');
}

async function doProfileMirror() {
  const { projectId, threadId } = deployIds();
  const res = await api('/api/profile/mirror', { projectId, threadId });
  writeDeployOutput(res);
  const status = await api('/api/profile/status', { projectId, threadId });
  renderProfileSummary(status);
  showAlert('Profile mirror 完成', 'ok');
}

async function doSyncExport() {
  const { projectId, threadId } = deployIds();
  const res = await api('/api/sync/export', {
    projectId, threadId,
    outDir: document.getElementById('syncOutDir').value.trim(),
  });
  writeDeployOutput(res);
  showAlert('Sync package 导出完成', 'ok');
}

function syncImportParams() {
  const { projectId, threadId } = deployIds();
  return {
    projectId, threadId,
    packageDir: document.getElementById('syncPackageDir').value.trim(),
    trustedRootAuthorizationRefs: (document.getElementById('syncTrustRefs').value || '')
      .split(',').map((x) => x.trim()).filter(Boolean),
  };
}

async function doSyncImport() {
  const params = syncImportParams();
  const desc = await api('/api/sync/import/describe', params);
  const operationChallenge = await prepareWebAuthChallenge(desc.authorization_text);
  const res = await api('/api/sync/import', {
    ...params,
    operationConfirmChallengeId: operationChallenge.confirmChallengeId,
    operationConfirmContentSha256: operationChallenge.confirmContentSha256,
  });
  writeDeployOutput(res);
  showAlert('Sync package 导入完成：' + String(res.status || 'ok'), 'ok');
  await refreshStatus();
}

function disasterParams() {
  const { projectId, threadId } = deployIds();
  return {
    projectId, threadId,
    packageDir: document.getElementById('disPackageDir').value.trim(),
    replicaIdentity: document.getElementById('disReplicaIdentity').value.trim(),
    replicaChannel: document.getElementById('disReplicaChannel').value.trim(),
  };
}

function renderDisasterStatus(res) {
  renderKeyValueBox('disasterSummary', '结构化灾备状态', [
    ['state', String(res.state || '-')],
    ['evidence_id', String(res.evidence_id || '(none)')],
    ['evidence_count', String(res.evidence_count ?? 0)],
    ['source_txn_closure_digest', String(res.source_txn_closure_digest || '-')],
    ['gaps', Array.isArray(res.gaps) && res.gaps.length ? res.gaps.join('; ') : '(none)'],
    ['invalid_reasons', Array.isArray(res.invalid_reasons) && res.invalid_reasons.length ? res.invalid_reasons.join('; ') : '(none)'],
  ]);
}

async function doDisasterStatus() {
  const { projectId, threadId } = deployIds();
  const res = await api('/api/disaster/status', { projectId, threadId });
  writeDeployOutput(res);
  renderDisasterStatus(res);
}

async function doDisasterVerify() {
  const params = disasterParams();
  const res = await api('/api/disaster/verify', params);
  writeDeployOutput(res);
  const status = await api('/api/disaster/status', { projectId: params.projectId, threadId: params.threadId });
  renderDisasterStatus(status);
  showAlert('灾备验证完成，状态：' + String(res.state), res.state === 'disaster_redundant' ? 'ok' : 'err');
}

async function doDisasterDrill() {
  const res = await api('/api/disaster/drill', disasterParams());
  writeDeployOutput(res);
  showAlert('灾备演练完成，状态：' + String(res.state), res.state === 'disaster_redundant' ? 'ok' : 'err');
}

async function doMigrationDrill() {
  const { projectId, threadId } = deployIds();
  const res = await api('/api/migrate', {
    projectId, threadId,
    kind: document.getElementById('migrateKind').value,
    outDir: document.getElementById('migrateOutDir').value.trim(),
  });
  writeDeployOutput(res);
  showAlert('迁移演练完成，lossless=' + String(res.lossless_roundtrip), res.lossless_roundtrip ? 'ok' : 'err');
}

async function shutdownServer() {
  await api('/api/shutdown', {});
  document.body.textContent = '';
  const msg = document.createElement('div');
  msg.style.padding = '40px';
  msg.style.fontFamily = 'sans-serif';
  msg.style.color = 'var(--fg)';
  msg.textContent = 'thp web 已安全退出（无后台常驻进程）。';
  document.body.appendChild(msg);
}

wireDropAndFile('adoptText');
wireDropAndFile('recReceipt');
wireDropAndFile('ckptText');
wireDropAndFile('saveText');
// 回执行显隐跟随回执勾选——永久摊开只会诱导误填触发吞没守卫（小A review 刺2）
document.getElementById('saveIsReceipt').addEventListener('change', function() {
  document.getElementById('saveReceiptRow').style.display = this.checked ? '' : 'none';
  if (!this.checked) {
    for (const id of ['saveReceiptPack', 'saveReceiptSources', 'saveReceiptTopics']) {
      const el = document.getElementById(id);
      if (el) el.value = '';
    }
    const ca = document.getElementById('saveReceiptConfirmAll');
    if (ca) ca.checked = false;
  }
});
// declarative shape UI must initialize before any interaction: without this call every
// data-shapes row renders simultaneously on first load, leaving visible inputs that the
// selected shape never reads — a silent-swallow violation of the shape-honesty invariant
// (xaudit5 r4)
onOutShapeChange();
refreshStatus().catch(() => {});
</script>
</body>
</html>`;
}

export async function startThreadPassWeb(
  options: WebShellOptions,
): Promise<WebShellHandle> {
  const bindHost = options.host ?? '127.0.0.1';
  if (bindHost !== '127.0.0.1') {
    throw new Error('thp web MUST bind exclusively to 127.0.0.1');
  }
  const token = newHighEntropyToken(32);
  const idleMs = options.idleTimeoutMs ?? 15 * 60 * 1000;
  const confirmationMode = options.confirmationMode ?? 'local_challenge';
  let idleTimer: NodeJS.Timeout | undefined;
  let serverPort = 0;

  const pendingChallenges = new Map<
    string,
    {
      content_sha256: string;
      purpose: 'authorize_instruction' | 'accept_import';
      expires_at: number;
    }
  >();
  const pruneExpiredChallenges = () => {
    const now = Date.now();
    for (const [key, entry] of pendingChallenges.entries()) {
      if (entry.expires_at < now) pendingChallenges.delete(key);
    }
  };

  const consumeWebChallengeProof = (
    svc: ThreadPassService,
    body: Record<string, unknown>,
    rawText: string,
    challengeIdField = 'confirmChallengeId',
    contentShaField = 'confirmContentSha256',
  ) => {
    const challengeValue = body[challengeIdField];
    const challengeId =
      typeof challengeValue === 'string' && challengeValue.trim()
        ? challengeValue.trim()
        : undefined;
    if (challengeId) {
      const entry = pendingChallenges.get(challengeId);
      pendingChallenges.delete(challengeId);
      if (!entry || entry.expires_at < Date.now()) {
        throw new Error('Human confirmation challenge is missing, already used, or expired');
      }
      const actualSha = sha256Hex(normalizeConfirmationText(rawText));
      if (entry.content_sha256 !== actualSha) {
        throw new Error('Human confirmation challenge content SHA-256 mismatch');
      }
      const suppliedSha = body[contentShaField];
      if (
        typeof suppliedSha === 'string' &&
        suppliedSha.trim() !== actualSha
      ) {
        throw new Error(`Human confirmation ${contentShaField} mismatch`);
      }
      const ceremonyEvidenceSha256 = sha256Hex(canonicalJson({
        threadpass_web_confirmation_challenge: true,
        challenge_id: challengeId,
        content_sha256: entry.content_sha256,
        mode: confirmationMode,
      }));
      return svc.issueConfirmationProofForTrustedChannel(rawText, entry.purpose, 'thp_web', {
        ceremonyEvidenceSha256,
      });
    }
    if (body.confirmAuthorize) {
      throw new Error(
        'confirmAuthorize requires a server-issued confirmation challenge from /api/confirm/prepare bound to the reviewed content hash',
      );
    }
    return undefined;
  };

  const parseWebHostWindowEpoch = (val: unknown): number | undefined => {
    const raw = typeof val === 'number' ? String(val) : typeof val === 'string' ? val.trim() : '';
    if (!raw) return undefined;
    if (!/^\d+$/.test(raw)) throw new Error('hostWindowEpoch must be a non-negative integer');
    return Number(raw);
  };

  const trimStr = (val: unknown): string | undefined =>
    typeof val === 'string' && val.trim() ? val.trim() : undefined;

  const readWebTranscriptOptions = (body: Record<string, unknown>) => ({
    transcriptFilePath: trimStr(body.transcriptFilePath),
    machineHostname: trimStr(body.machineHostname),
    machineFingerprint: trimStr(body.machineFingerprint),
    cloudProvider: trimStr(body.cloudProvider),
    remoteUri: trimStr(body.remoteUri),
    hostSessionId: trimStr(body.hostSessionId),
    uploadedTranscriptText:
      typeof body.uploadedTranscriptText === 'string' ? body.uploadedTranscriptText : undefined,
    uploadedTranscriptFilename: trimStr(body.uploadedTranscriptFilename),
    sessionBeacon: trimStr(body.sessionBeacon),
    accountScope: trimStr(body.accountScope),
    transcriptNote: trimStr(body.transcriptNote),
  });

  const parseWebBudget = (body: Record<string, unknown>) => {
    let perTurn = 24000;
    if (body.perTurnLimit !== undefined) {
      if (typeof body.perTurnLimit !== 'number' || !Number.isFinite(body.perTurnLimit) || body.perTurnLimit < 700) {
        throw new Error('perTurnLimit must be a number >= 700');
      }
      perTurn = body.perTurnLimit;
    }
    return {
      effective_context_budget: 120000,
      per_turn_input_limit: perTurn,
      budget_confidence: 'heuristic' as const,
      supports_attachments: true,
    };
  };

  const isAllowedOriginOrHost = (req: http.IncomingMessage): boolean => {
    const allowedHosts = new Set([
      `127.0.0.1:${serverPort}`,
      `localhost:${serverPort}`,
    ]);
    const hostHdr = (req.headers.host ?? '').toLowerCase();
    if (!allowedHosts.has(hostHdr)) {
      return false;
    }
    const origin = req.headers.origin;
    if (origin) {
      const allowedOrigins = new Set([
        `http://127.0.0.1:${serverPort}`,
        `http://localhost:${serverPort}`,
      ]);
      if (!allowedOrigins.has(origin.toLowerCase())) {
        return false;
      }
    }
    return true;
  };

  const server = http.createServer(async (req, res) => {
    resetIdleTimer();
    if (!isAllowedOriginOrHost(req)) {
      sendJson(res, 403, { error: 'Forbidden Host/Origin (DNS Rebinding protection)' });
      return;
    }

    const reqUrl = new URL(req.url ?? '/', `http://127.0.0.1:${serverPort}`);
    if (req.method === 'GET' && reqUrl.pathname === '/') {
      const qTok = reqUrl.searchParams.get('token');
      if (qTok !== token) {
        sendJson(res, 401, { error: 'Unauthorized: invalid or missing session token' });
        return;
      }
      const html = renderHtmlPage(
        token,
        options.initialProjectId ?? '',
        options.initialThreadId ?? '',
      );
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy':
          "default-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'",
      });
      res.end(html);
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname.startsWith('/api/')) {
      const hdrTok = req.headers['x-threadpass-token'];
      if (hdrTok !== token) {
        sendJson(res, 401, { error: 'Unauthorized: invalid X-ThreadPass-Token' });
        return;
      }
      try {
        const body = await readJsonBody(req);
        const svc = options.service;

          const rejectUnknownShapeKeys = (endpoint: string, allowed: ReadonlySet<string>) => {
            const extras = Object.keys(body).filter((k) => !allowed.has(k) && body[k] !== undefined && body[k] !== null && body[k] !== '');
            if (extras.length > 0) {
              throw new Error(endpoint + ': field(s) ' + extras.join(', ') + ' are silently meaningless in this shape (consumed: ' + [...allowed].join(', ') + ') — refusing to swallow shape parameters');
            }
          };

        if (reqUrl.pathname === '/api/projects') {
          rejectUnknownShapeKeys('/api/projects', new Set());
          sendJson(res, 200, { projects: svc.listProjects() });
          return;
        }
        if (reqUrl.pathname === '/api/threads') {
          rejectUnknownShapeKeys('/api/threads', new Set(['projectId']));
          sendJson(res, 200, { project_id: reqBodyStr(body, 'projectId'), threads: svc.listThreads(reqBodyStr(body, 'projectId')) });
          return;
        }
        if (reqUrl.pathname === '/api/streams') {
          rejectUnknownShapeKeys('/api/streams', new Set(['projectId', 'threadId']));
          sendJson(res, 200, { project_id: reqBodyStr(body, 'projectId'), thread_id: reqBodyStr(body, 'threadId'), streams: svc.listStreams(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId')) });
          return;
        }
        if (reqUrl.pathname === '/api/init') {
          rejectUnknownShapeKeys('/api/init', new Set(['projectId', 'threadId', 'mainStreamId', 'summary', 'workspaceDir', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'sessionBeacon', 'accountScope']));
          const summary = trimStr(body.summary);
          const summaryText = summary ?? 'Initialize ThreadPass Main coordination stream.';
          const proof = consumeWebChallengeProof(svc, body, summaryText);
          sendJson(
            res,
            200,
            svc.initThread({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: trimStr(body.threadId),
              mainStreamId: trimStr(body.mainStreamId),
              summary,
              confirmationProof: proof,
              workspaceDir: trimStr(body.workspaceDir),
              ...readWebTranscriptOptions(body),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/status') {
          sendJson(
            res,
            200,
            svc.getStatus(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId')),
          );
          return;
        }
        if (reqUrl.pathname === '/api/prompt/adopt-extract') {
          sendJson(res, 200, {
            prompt: svc.getAdoptExtractPrompt(
              typeof body.sourceLabel === 'string' && body.sourceLabel.trim()
                ? body.sourceLabel.trim()
                : undefined,
              { sessionBeacon: trimStr(body.sessionBeacon) },
            ),
          });
          return;
        }
        if (reqUrl.pathname === '/api/prompt/checkpoint') {
          sendJson(
            res,
            200,
            svc.getCheckpointPrompt(
              reqBodyStr(body, 'projectId'),
              reqBodyStr(body, 'threadId'),
              typeof body.streamId === 'string' && body.streamId.trim() ? body.streamId.trim() : undefined,
              {
                sessionBeacon: trimStr(body.sessionBeacon),
                hostSessionId: trimStr(body.hostSessionId),
              },
            ),
          );
          return;
        }
        if (reqUrl.pathname === '/api/confirm/prepare') {
          rejectUnknownShapeKeys('/api/confirm/prepare', new Set(['contentText', 'purpose']));
          pruneExpiredChallenges();
          const contentText = String(body.contentText ?? '');
          if (!contentText.trim()) {
            throw new Error('confirm/prepare requires non-empty contentText');
          }
          const purpose =
            body.purpose === 'authorize_instruction' || body.purpose === 'accept_import'
              ? body.purpose
              : body.purpose === undefined
                ? 'authorize_instruction'
                : null;
          if (!purpose) {
            throw new Error('confirm/prepare only supports purpose authorize_instruction or accept_import');
          }
          const now = Date.now();
          const normalized = normalizeConfirmationText(contentText);
          const contentSha = sha256Hex(normalized);
          const challengeId = `chk_${newHighEntropyToken(16)}`;
          pendingChallenges.set(challengeId, {
            content_sha256: contentSha,
            purpose,
            expires_at: now + 5 * 60 * 1000,
          });
          sendJson(res, 200, {
            challenge_id: challengeId,
            content_sha256: contentSha,
            review_code: contentSha.slice(0, 8),
            byte_length: Buffer.byteLength(normalized, 'utf8'),
            preview: normalized.length > 240 ? `${normalized.slice(0, 240)}...` : normalized,
          });
          return;
        }
        if (reqUrl.pathname === '/api/ingest') {
          rejectUnknownShapeKeys('/api/ingest', new Set(['projectId', 'threadId', 'streamId', 'rawText', 'expectedBaseAnchorId', 'hostWindowEpoch', 'ackBatchId', 'ackMessageIds', 'workspaceDir', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'sessionBeacon', 'accountScope']));
          const rawText = String(body.rawText ?? '');
          const proof = consumeWebChallengeProof(svc, body, rawText);
          sendJson(
            res,
            200,
            svc.ingestReply({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              streamId: reqBodyStr(body, 'streamId'),
              rawText,
              expectedBaseAnchorId: trimStr(body.expectedBaseAnchorId),
              hostWindowEpoch: parseWebHostWindowEpoch(body.hostWindowEpoch),
              confirmationProof: proof,
              ackBatchId: trimStr(body.ackBatchId),
              ackMessageIds: Array.isArray(body.ackMessageIds)
                ? body.ackMessageIds.map(String)
                : undefined,
              workspaceDir: trimStr(body.workspaceDir),
              ...readWebTranscriptOptions(body),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/mailbox/send') {
          rejectUnknownShapeKeys('/api/mailbox/send', new Set(['projectId', 'threadId', 'fromStreamId', 'targetStreamId', 'text', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize']));
          const text = String(body.text ?? '');
          const proof = consumeWebChallengeProof(svc, body, text);
          sendJson(
            res,
            200,
            svc.sendMailboxMessage({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              fromStreamId: reqBodyStr(body, 'fromStreamId'),
              targetStreamId: reqBodyStr(body, 'targetStreamId'),
              text,
              confirmationProof: proof,
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/locate') {
          rejectUnknownShapeKeys('/api/locate', new Set(['projectId', 'threadId', 'streamId', 'sessionBeacon', 'roots', 'dryRun']));
          const rootsRaw = typeof body.roots === 'string' ? body.roots : '';
          sendJson(
            res,
            200,
            svc.locateTranscript({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              streamId: trimStr(body.streamId),
              sessionBeacon: trimStr(body.sessionBeacon),
              roots: rootsRaw.trim() ? splitRootList(rootsRaw, /\r?\n/) : undefined,
              dryRun: body.dryRun === true,
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/grep') {
          rejectUnknownShapeKeys(
            '/api/grep',
            new Set(['projectId', 'threadId', 'streamId', 'sessionBeacon', 'query', 'maxHits', 'maxOutputBytes', 'maxSnippetChars', 'cursor']),
          );
          const optPosInt = (name: string): number | undefined => {
            const v = body[name];
            if (v === undefined || v === null || v === '') return undefined;
            if (typeof v !== 'number' || !Number.isFinite(v) || v < 1) {
              throw new Error(`${name} must be a positive number`);
            }
            return Math.floor(v);
          };
          sendJson(
            res,
            200,
            svc.grepMemory({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              streamId: trimStr(body.streamId),
              sessionBeacon: trimStr(body.sessionBeacon),
              query: reqBodyStr(body, 'query'),
              maxHits: optPosInt('maxHits'),
              maxOutputBytes: optPosInt('maxOutputBytes'),
              maxSnippetChars: optPosInt('maxSnippetChars'),
              cursor: trimStr(body.cursor),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/adopt') {
          rejectUnknownShapeKeys('/api/adopt', new Set(['projectId', 'threadId', 'rawText', 'sourceLabel', 'allowForeignCanonical', 'workspaceDir', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'sessionBeacon', 'accountScope']));
          const rawText = String(body.rawText ?? '');
          const proof = consumeWebChallengeProof(svc, body, rawText);
          sendJson(
            res,
            200,
            svc.adoptExternal({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              sourceLabel: trimStr(body.sourceLabel) ?? 'web_adopt',
              rawText,
              confirmationProof: proof,
              allowForeignCanonical: Boolean(body.allowForeignCanonical),
              workspaceDir: trimStr(body.workspaceDir),
              ...readWebTranscriptOptions(body),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/reconcile/pack') {
          rejectUnknownShapeKeys('/api/reconcile/pack', new Set(['projectId', 'threadId', 'sourceStreamIds', 'targetStreamId', 'newTargetStreamId', 'allowSingleSourceAbsorb', 'healDivergence', 'mainGoal', 'workspaceDir', 'sessionBeacon', 'perTurnLimit', 'writeAttachment', 'writePartAttachments']));
          sendJson(
            res,
            200,
            svc.packReconcile({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              sourceStreamIds: Array.isArray(body.sourceStreamIds)
                ? body.sourceStreamIds.map(String)
                : undefined,
              allowSingleSourceAbsorb: body.allowSingleSourceAbsorb === true ? true : undefined,
              healDivergence: body.healDivergence === true ? true : undefined,
              targetStreamId: trimStr(body.targetStreamId),
              newTargetStreamId: trimStr(body.newTargetStreamId),
              mainGoal: trimStr(body.mainGoal),
              workspaceDir: trimStr(body.workspaceDir),
              sessionBeacon: trimStr(body.sessionBeacon),
              budget: parseWebBudget(body),
              writeAttachment: Boolean(body.writeAttachment),
              writePartAttachments: Boolean(body.writePartAttachments),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/reconcile/commit') {
          rejectUnknownShapeKeys('/api/reconcile/commit', new Set(['projectId', 'threadId', 'sourceStreamIds', 'targetStreamId', 'newTargetStreamId', 'receiptRawText', 'packEnvelopeId', 'confirmedConflictTopics', 'confirmAllConflicts', 'workspaceDir', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'sessionBeacon', 'accountScope']));
          const receiptRawText = String(body.receiptRawText ?? '');
          const commitTopics = Array.isArray(body.confirmedConflictTopics)
            ? body.confirmedConflictTopics.map(String)
            : undefined;
          const commitConfirmAll =
            typeof body.confirmAllConflicts === 'boolean' ? body.confirmAllConflicts : undefined;
          const proof = consumeWebChallengeProof(
            svc,
            body,
            reconcileAuthorizationContent(receiptRawText, commitTopics, commitConfirmAll),
          );
          sendJson(
            res,
            200,
            svc.commitReconcile({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              targetStreamId: trimStr(body.targetStreamId),
              newTargetStreamId: trimStr(body.newTargetStreamId),
              sourceStreamIds: Array.isArray(body.sourceStreamIds)
                ? body.sourceStreamIds.map(String)
                : [],
              receiptRawText,
              packEnvelopeId: trimStr(body.packEnvelopeId),
              confirmedConflictTopics: commitTopics,
              confirmAllConflicts: commitConfirmAll,
              confirmationProof: proof,
              workspaceDir: trimStr(body.workspaceDir),
              ...readWebTranscriptOptions(body),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/handoff/pack') {
          rejectUnknownShapeKeys('/api/handoff/pack', new Set(['projectId', 'threadId', 'streamId', 'goalOverride', 'workspaceDir', 'sessionBeacon', 'reuseSession', 'perTurnLimit', 'writeAttachment', 'writePartAttachments']));
          sendJson(
            res,
            200,
            svc.packHandoff({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              streamId: trimStr(body.streamId),
              goalOverride: trimStr(body.goalOverride),
              workspaceDir: trimStr(body.workspaceDir),
              sessionBeacon: trimStr(body.sessionBeacon),
              reuseSession: body.reuseSession === true,
              budget: parseWebBudget(body),
              writeAttachment: Boolean(body.writeAttachment),
              writePartAttachments: Boolean(body.writePartAttachments),
            }),
          );
          return;
        }
        if (
          reqUrl.pathname === '/api/handoff/migrate/describe' ||
          reqUrl.pathname === '/api/handoff/migrate'
        ) {
          rejectUnknownShapeKeys(
            reqUrl.pathname,
            reqUrl.pathname === '/api/handoff/migrate/describe'
              ? new Set(['projectId', 'threadId', 'streamId', 'hostSessionId'])
              : new Set(['projectId', 'threadId', 'streamId', 'hostSessionId', 'targetHarvested', 'goalOverride', 'workspaceDir', 'sessionBeacon', 'perTurnLimit', 'writeAttachment', 'writePartAttachments', 'confirmChallengeId', 'confirmContentSha256']),
          );
          const desc = svc.describeHostWindowMigration({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            streamId: trimStr(body.streamId),
            hostSessionId: reqBodyStr(body, 'hostSessionId'),
          });
          if (reqUrl.pathname === '/api/handoff/migrate/describe') {
            sendJson(res, 200, desc);
            return;
          }
          const proof = consumeWebChallengeProof(svc, body, desc.confirmation_text);
          sendJson(
            res,
            200,
            svc.migrateHostWindow({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              streamId: desc.stream_id,
              hostSessionId: desc.host_session_id,
              confirmationProof: proof,
              targetHarvested: body.targetHarvested === true,
              goalOverride: trimStr(body.goalOverride),
              workspaceDir: trimStr(body.workspaceDir),
              sessionBeacon: trimStr(body.sessionBeacon),
              budget: parseWebBudget(body),
              writeAttachment: Boolean(body.writeAttachment),
              writePartAttachments: Boolean(body.writePartAttachments),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/fork/describe-act-as-main') {
          rejectUnknownShapeKeys('/api/fork/describe-act-as-main', new Set(['projectId', 'threadId', 'originStreamId', 'sourceAnchorId', 'workerStreamId', 'workspaceDir', 'taskBrief', 'permissionBoundary', 'expectedArtifacts', 'grantId', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'sessionBeacon', 'accountScope']));
          const strictOptionalString = (name: string): string | undefined => {
            const value = body[name];
            if (value === undefined) return undefined;
            if (typeof value !== 'string' || !value.trim()) throw new Error(`${name} must be a non-empty string`);
            return value.trim();
          };
          const strictStringArray = (name: string): string[] | undefined => {
            const value = body[name];
            if (value === undefined) return undefined;
            if (!Array.isArray(value) || value.some((x) => typeof x !== 'string' || !x.trim())) {
              throw new Error(`${name} must be an array of non-empty strings`);
            }
            return value.map((x) => String(x).trim());
          };
          sendJson(
            res,
            200,
            svc.describeForkActAsMainOperation({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              originStreamId: trimStr(body.originStreamId),
              sourceAnchorId: trimStr(body.sourceAnchorId),
              workerStreamId: strictOptionalString('workerStreamId'),
              workspaceDir: strictOptionalString('workspaceDir'),
              taskBrief: reqBodyStr(body, 'taskBrief'),
              permissionBoundary: strictStringArray('permissionBoundary'),
              expectedArtifacts: strictStringArray('expectedArtifacts'),
              grantId: strictOptionalString('grantId'),
              ...readWebTranscriptOptions(body),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/fork') {
          rejectUnknownShapeKeys('/api/fork', new Set(['projectId', 'threadId', 'taskBrief', 'originStreamId', 'sourceAnchorId', 'workerStreamId', 'workspaceDir', 'actAsMain', 'requireDisasterRedundant', 'perTurnLimit', 'writeAttachment', 'writePartAttachments', 'permissionBoundary', 'expectedArtifacts', 'grantId', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize', 'operationConfirmChallengeId', 'operationConfirmContentSha256', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'sessionBeacon', 'accountScope']));
          const taskBrief = reqBodyStr(body, 'taskBrief');
          const strictOptionalString = (name: string): string | undefined => {
            const value = body[name];
            if (value === undefined) return undefined;
            if (typeof value !== 'string' || !value.trim()) throw new Error(`${name} must be a non-empty string`);
            return value.trim();
          };
          const strictStringArray = (name: string): string[] | undefined => {
            const value = body[name];
            if (value === undefined) return undefined;
            if (!Array.isArray(value) || value.some((x) => typeof x !== 'string' || !x.trim())) {
              throw new Error(`${name} must be an array of non-empty strings`);
            }
            return value.map((x) => String(x).trim());
          };
          const workspaceDir = strictOptionalString('workspaceDir');
          const workerStreamId = strictOptionalString('workerStreamId');
          const sessionBeacon = strictOptionalString('sessionBeacon');
          const grantId = strictOptionalString('grantId');
          const permissionBoundary = strictStringArray('permissionBoundary');
          const expectedArtifacts = strictStringArray('expectedArtifacts');
          const transcriptOptions = readWebTranscriptOptions(body);
          const proof = consumeWebChallengeProof(
            svc,
            body,
            canonicalDispatchBriefText({
              taskBrief,
              workerStreamId,
              workspaceDir,
              permissionBoundary,
              expectedArtifacts,
              grantId,
              sessionBeacon,
              accountScope: transcriptOptions.accountScope,
              transcriptFilePath: transcriptOptions.transcriptFilePath,
              machineHostname: transcriptOptions.machineHostname,
              machineFingerprint: transcriptOptions.machineFingerprint,
              cloudProvider: transcriptOptions.cloudProvider,
              remoteUri: transcriptOptions.remoteUri,
              hostSessionId: transcriptOptions.hostSessionId,
              uploadedTranscriptSha256: transcriptOptions.uploadedTranscriptText === undefined ? undefined : sha256Hex(transcriptOptions.uploadedTranscriptText),
              uploadedTranscriptFilename: transcriptOptions.uploadedTranscriptFilename,
              transcriptNote: transcriptOptions.transcriptNote,
            }),
          );
          const actAsMain = Boolean(body.actAsMain);
          let operationProof;
          if (actAsMain) {
            const desc = svc.describeForkActAsMainOperation({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              originStreamId: trimStr(body.originStreamId),
              sourceAnchorId: trimStr(body.sourceAnchorId),
              workerStreamId,
              workspaceDir,
              taskBrief,
              permissionBoundary,
              expectedArtifacts,
              grantId,
              ...transcriptOptions,
            });
            operationProof = consumeWebChallengeProof(
              svc,
              body,
              desc.authorization_text,
              'operationConfirmChallengeId',
              'operationConfirmContentSha256',
            );
            if (!operationProof) {
              throw new Error('actAsMain requires an operation confirmation challenge');
            }
          }
          sendJson(
            res,
            200,
            svc.forkDispatch({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              originStreamId: trimStr(body.originStreamId),
              sourceAnchorId: trimStr(body.sourceAnchorId),
              workerStreamId,
              workspaceDir,
              taskBrief,
              permissionBoundary,
              expectedArtifacts,
              grantId,
              confirmationProof: proof,
              operationProof,
              budget: parseWebBudget(body),
              writeAttachment: Boolean(body.writeAttachment),
              writePartAttachments: Boolean(body.writePartAttachments),
              requireDisasterRedundant: Boolean(body.requireDisasterRedundant),
              actAsMain,
              ...transcriptOptions,
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/fsck') {
          rejectUnknownShapeKeys('/api/fsck', new Set(['projectId', 'threadId', 'rebuildSqlite']));
          sendJson(
            res,
            200,
            svc.runFsck(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId'), {
              rebuildSqlite: Boolean(body.rebuildSqlite),
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/peek') {
          rejectUnknownShapeKeys('/api/peek', new Set(['projectId', 'threadId', 'streamId', 'fromEventId', 'toEventId']));
          const streamId = reqBodyStr(body, 'streamId');
          const optionalStr = (name: string): string | undefined => {
            const value = body[name];
            if (value === undefined || value === null) return undefined;
            if (typeof value !== 'string') throw new Error(`${name} must be a string`);
            const trimmed = value.trim();
            return trimmed ? trimmed : undefined;
          };
          const fromEventId = optionalStr('fromEventId');
          const toEventId = optionalStr('toEventId');
          const lines = svc.peekStream(
            reqBodyStr(body, 'projectId'),
            reqBodyStr(body, 'threadId'),
            streamId,
            fromEventId || toEventId
              ? { ...(fromEventId ? { fromEventId } : {}), ...(toEventId ? { toEventId } : {}) }
              : undefined,
          );
          sendJson(res, 200, { stream_id: streamId, count: lines.length, lines });
          return;
        }
        if (reqUrl.pathname === '/api/grant/describe-issue' || reqUrl.pathname === '/api/grant/issue') {
          rejectUnknownShapeKeys('/api/grant/issue', new Set(['projectId', 'threadId', 'issuerStreamId', 'granteeStreamId', 'parentGrantId', 'maxTotalSpawns', 'maxDepth', 'canRedelegate', 'operationConfirmChallengeId', 'operationConfirmContentSha256', 'confirmAuthorize']));
          if (
            typeof body.maxTotalSpawns !== 'number' ||
            !Number.isInteger(body.maxTotalSpawns) ||
            body.maxTotalSpawns < 1
          ) {
            throw new Error('maxTotalSpawns must be a finite integer >= 1');
          }
          let maxDepth = 0;
          if (body.maxDepth !== undefined) {
            if (typeof body.maxDepth !== 'number' || !Number.isInteger(body.maxDepth) || body.maxDepth < 0) {
              throw new Error('maxDepth must be a finite integer >= 0');
            }
            maxDepth = body.maxDepth;
          }
          const grantParams = {
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            issuerStreamId:
              typeof body.issuerStreamId === 'string' && body.issuerStreamId.trim()
                ? body.issuerStreamId.trim()
                : undefined,
            granteeStreamId: reqBodyStr(body, 'granteeStreamId'),
            parentGrantId:
              typeof body.parentGrantId === 'string' && body.parentGrantId.trim()
                ? body.parentGrantId.trim()
                : undefined,
            maxTotalSpawns: body.maxTotalSpawns,
            maxDepth,
            canRedelegate: Boolean(body.canRedelegate),
          };
          const desc = svc.describeGrantIssueOperation(grantParams);
          if (reqUrl.pathname === '/api/grant/describe-issue') {
            sendJson(res, 200, desc);
            return;
          }
          const operationProof = consumeWebChallengeProof(
            svc,
            body,
            desc.authorization_text,
            'operationConfirmChallengeId',
            'operationConfirmContentSha256',
          );
          sendJson(
            res,
            200,
            svc.issueDispatchGrant({
              ...grantParams,
              operationProof,
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/grant/describe-revoke' || reqUrl.pathname === '/api/grant/revoke') {
          rejectUnknownShapeKeys('/api/grant/revoke', new Set(['projectId', 'threadId', 'grantId', 'reason', 'operationConfirmChallengeId', 'operationConfirmContentSha256', 'confirmAuthorize']));
          const revokeParams = {
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            grantId: reqBodyStr(body, 'grantId'),
            reason: typeof body.reason === 'string' && body.reason.trim() ? body.reason.trim() : undefined,
          };
          const desc = svc.describeGrantRevokeOperation(revokeParams);
          if (reqUrl.pathname === '/api/grant/describe-revoke') {
            sendJson(res, 200, desc);
            return;
          }
          const operationProof = consumeWebChallengeProof(
            svc,
            body,
            desc.authorization_text,
            'operationConfirmChallengeId',
            'operationConfirmContentSha256',
          );
          sendJson(
            res,
            200,
            svc.revokeDispatchGrant({
              ...revokeParams,
              operationProof,
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/gc') {
          rejectUnknownShapeKeys('/api/gc', new Set(['projectId', 'threadId', 'gracePeriodMs']));
          let gracePeriodMs = 0;
          if (body.gracePeriodMs !== undefined) {
            if (
              typeof body.gracePeriodMs !== 'number' ||
              !Number.isInteger(body.gracePeriodMs) ||
              body.gracePeriodMs < 0
            ) {
              throw new Error('gracePeriodMs must be a finite integer >= 0');
            }
            gracePeriodMs = body.gracePeriodMs;
          }
          sendJson(
            res,
            200,
            svc.engine.gcOrphanBlobs(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId'), {
              gracePeriodMs,
            }),
          );
          return;
        }
        if (reqUrl.pathname === '/api/device/show') {
          sendJson(res, 200, {
            device_id: svc.engine.identity.device_id,
            machine_fingerprint: svc.engine.machine.machine_fingerprint,
            machine_hostname: svc.engine.machine.hostname,
            fingerprint_source: svc.engine.machine.fingerprint_source,
            public_key_spki_b64: svc.engine.identity.public_key_spki_b64,
            home_dir: svc.engine.homeDir,
            trusted_keys: loadTrustedDeviceKeys(svc.engine.homeDir).keys,
          });
          return;
        }
        if (reqUrl.pathname === '/api/device/describe-pin' || reqUrl.pathname === '/api/device/pin') {
          rejectUnknownShapeKeys('/api/device/pin', new Set(['projectId', 'deviceId', 'publicKeySpkiB64', 'threadId', 'operationConfirmChallengeId', 'operationConfirmContentSha256', 'confirmAuthorize']));
          const pinParams = {
            projectId: reqBodyStr(body, 'projectId'),
            deviceId: reqBodyStr(body, 'deviceId'),
            publicKeySpkiB64: reqBodyStr(body, 'publicKeySpkiB64'),
            threadId: typeof body.threadId === 'string' && body.threadId.trim() ? body.threadId.trim() : undefined,
          };
          const desc = svc.describeDevicePinOperation(pinParams);
          if (reqUrl.pathname === '/api/device/describe-pin') {
            sendJson(res, 200, desc);
            return;
          }
          const operationProof = consumeWebChallengeProof(svc, body, desc.authorization_text, 'operationConfirmChallengeId', 'operationConfirmContentSha256');
          sendJson(res, 200, svc.pinDeviceKey(pinParams.projectId, pinParams.deviceId, pinParams.publicKeySpkiB64, pinParams.threadId, operationProof));
          return;
        }
        if (reqUrl.pathname === '/api/device/describe-revoke' || reqUrl.pathname === '/api/device/revoke') {
          rejectUnknownShapeKeys('/api/device/revoke', new Set(['projectId', 'deviceId', 'status', 'pinnedTxnIds', 'threadId', 'operationConfirmChallengeId', 'operationConfirmContentSha256', 'confirmAuthorize']));
          const status = body.status === undefined ? 'revoked' : String(body.status);
          if (status !== 'revoked' && status !== 'retired') {
            throw new Error("device status must be 'revoked' or 'retired'");
          }
          const pinnedTxnIds = Array.isArray(body.pinnedTxnIds) ? body.pinnedTxnIds.map((x) => String(x)).filter(Boolean) : [];
          const revokeParams = { projectId: reqBodyStr(body, 'projectId'), deviceId: reqBodyStr(body, 'deviceId'), status: status as 'revoked' | 'retired', pinnedTxnIds, threadId: typeof body.threadId === 'string' && body.threadId.trim() ? body.threadId.trim() : undefined };
          const desc = svc.describeDeviceRevokeOperation(revokeParams);
          if (reqUrl.pathname === '/api/device/describe-revoke') {
            sendJson(res, 200, desc);
            return;
          }
          const operationProof = consumeWebChallengeProof(svc, body, desc.authorization_text, 'operationConfirmChallengeId', 'operationConfirmContentSha256');
          sendJson(res, 200, svc.revokeOrRetireDeviceKey(revokeParams.projectId, revokeParams.deviceId, revokeParams.status, pinnedTxnIds, operationProof, revokeParams.threadId));
          return;
        }
        if (reqUrl.pathname === '/api/out') {
          rejectUnknownShapeKeys('/api/out', new Set(['projectId', 'threadId', 'streamId', 'sourceStreamIds', 'briefs', 'migrateToHostSessionId', 'goal', 'targetHarvested', 'requireDisasterRedundant', 'workspaceDir', 'sessionBeacon', 'reuseSession', 'perTurnLimit', 'writeAttachment', 'writePartAttachments', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize', 'allowSingleSourceAbsorb', 'targetStreamId', 'newTargetStreamId']));
          const sources = Array.isArray(body.sourceStreamIds)
            ? body.sourceStreamIds.map((x) => String(x).trim()).filter(Boolean)
            : undefined;
          const briefs = Array.isArray(body.briefs)
            ? body.briefs.map((b, briefIdx) => {
                if (!b || typeof b !== 'object') throw new Error('briefs must be objects');
                const rec = b as Record<string, unknown>;
                // per-brief unknown fields must fail closed — the relay endpoint validates its
                // briefs this way while /api/out silently dropped them, an asymmetric swallow
                // of shape parameters (xaudit5 r8)
                const briefAllowedKeys = new Set(['taskBrief', 'workerStreamId', 'workspaceDir', 'grantId', 'permissionBoundary', 'expectedArtifacts', 'actAsMain', 'sessionBeacon', 'accountScope', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'confirmChallengeId', 'confirmContentSha256']);
                const briefUnknownKeys = Object.keys(rec).filter((k) => !briefAllowedKeys.has(k) && rec[k] !== undefined && rec[k] !== null && rec[k] !== '');
                if (briefUnknownKeys.length > 0) {
                  throw new Error(`briefs #${briefIdx + 1} has unsupported field(s) ${briefUnknownKeys.join(', ')}; shape parameters must not be silently dropped — supported: ${[...briefAllowedKeys].join(', ')}`);
                }
                const taskBrief = typeof rec.taskBrief === 'string' ? rec.taskBrief : '';
                const stringArrayField = (name: string): string[] | undefined => {
                  const value = rec[name];
                  if (value === undefined) return undefined;
                  if (!Array.isArray(value) || value.some((x) => typeof x !== 'string' || !x.trim())) {
                    throw new Error(`briefs.${name} must be an array of non-empty strings`);
                  }
                  return value.map((x) => String(x).trim());
                };
                const optionalStringField = (name: string): string | undefined => {
                  const value = rec[name];
                  if (value === undefined) return undefined;
                  if (typeof value !== 'string' || !value.trim()) throw new Error(`briefs.${name} must be a non-empty string`);
                  return value.trim();
                };
                if (rec.actAsMain !== undefined && typeof rec.actAsMain !== 'boolean') {
                  throw new Error('briefs.actAsMain must be a boolean');
                }
                if (rec.actAsMain === true) {
                  throw new Error('batch actAsMain briefs are a service-internal capability: each requires its own epoch-offset-bound operation proof ceremony that cannot compress into one batch gesture; use the single-fork actAsMain path instead');
                }
                const workerStreamId = optionalStringField('workerStreamId');
                const workspaceDir = optionalStringField('workspaceDir');
                const grantId = optionalStringField('grantId');
                const permissionBoundary = stringArrayField('permissionBoundary');
                const expectedArtifacts = stringArrayField('expectedArtifacts');
                const sessionBeacon = optionalStringField('sessionBeacon');
                const accountScope = optionalStringField('accountScope');
                const transcriptFilePath = optionalStringField('transcriptFilePath');
                const machineHostname = optionalStringField('machineHostname');
                const machineFingerprint = optionalStringField('machineFingerprint');
                const cloudProvider = optionalStringField('cloudProvider');
                const remoteUri = optionalStringField('remoteUri');
                const hostSessionId = optionalStringField('hostSessionId');
                const uploadedTranscriptFilename = optionalStringField('uploadedTranscriptFilename');
                const transcriptNote = optionalStringField('transcriptNote');
                if (rec.uploadedTranscriptText !== undefined && (typeof rec.uploadedTranscriptText !== 'string' || !rec.uploadedTranscriptText.trim())) {
                  throw new Error('briefs.uploadedTranscriptText must be a non-empty string');
                }
                const uploadedTranscriptText = typeof rec.uploadedTranscriptText === 'string' ? rec.uploadedTranscriptText : undefined;
                const effectiveWorkspace = workspaceDir ?? trimStr(body.workspaceDir);
                const briefProof = rec.confirmChallengeId !== undefined
                  ? consumeWebChallengeProof(
                      svc,
                      rec,
                      canonicalDispatchBriefText({
                        taskBrief,
                        workerStreamId,
                        workspaceDir: effectiveWorkspace,
                        permissionBoundary,
                        expectedArtifacts,
                        grantId,
                        sessionBeacon,
                        accountScope,
                        transcriptFilePath,
                        machineHostname,
                        machineFingerprint,
                        cloudProvider,
                        remoteUri,
                        hostSessionId,
                        uploadedTranscriptText,
                        uploadedTranscriptFilename,
                        transcriptNote,
                      }),
                    )
                  : undefined;
                return {
                  taskBrief,
                  ...(workerStreamId ? { workerStreamId } : {}),
                  ...(workspaceDir ? { workspaceDir } : {}),
                  ...(grantId ? { grantId } : {}),
                  ...(permissionBoundary ? { permissionBoundary } : {}),
                  ...(expectedArtifacts ? { expectedArtifacts } : {}),
                  ...(sessionBeacon ? { sessionBeacon } : {}),
                  ...(accountScope ? { accountScope } : {}),
                  ...(transcriptFilePath ? { transcriptFilePath } : {}),
                  ...(machineHostname ? { machineHostname } : {}),
                  ...(machineFingerprint ? { machineFingerprint } : {}),
                  ...(cloudProvider ? { cloudProvider } : {}),
                  ...(remoteUri ? { remoteUri } : {}),
                  ...(hostSessionId ? { hostSessionId } : {}),
                  ...(uploadedTranscriptText !== undefined ? { uploadedTranscriptText } : {}),
                  ...(uploadedTranscriptFilename ? { uploadedTranscriptFilename } : {}),
                  ...(transcriptNote ? { transcriptNote } : {}),
                  ...(rec.actAsMain !== undefined ? { actAsMain: rec.actAsMain } : {}),
                  ...(briefProof ? { confirmationProof: briefProof } : {}),
                };
              })
            : undefined;
          const migrateTarget = trimStr(body.migrateToHostSessionId);
          let confirmationProof: ReturnType<typeof consumeWebChallengeProof>;
          if (migrateTarget && !(sources && sources.length) && !(briefs && briefs.length)) {
            const desc = svc.describeHostWindowMigration({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              streamId: trimStr(body.streamId),
              hostSessionId: migrateTarget,
            });
            confirmationProof = consumeWebChallengeProof(svc, body, desc.confirmation_text);
          }
          sendJson(res, 200, svc.outUnified({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            streamId: trimStr(body.streamId),
            ...(migrateTarget ? { migrateToHostSessionId: migrateTarget } : {}),
            ...(sources && sources.length ? { sourceStreamIds: sources } : {}),
            ...(trimStr(body.goal) ? { goal: trimStr(body.goal) } : {}),
            ...(body.allowSingleSourceAbsorb === true ? { allowSingleSourceAbsorb: true } : {}),
            ...(trimStr(body.targetStreamId) ? { targetStreamId: trimStr(body.targetStreamId) } : {}),
            ...(trimStr(body.newTargetStreamId) ? { newTargetStreamId: trimStr(body.newTargetStreamId) } : {}),
            ...(briefs && briefs.length ? { briefs } : {}),
            ...(confirmationProof ? { confirmationProof } : {}),
            ...(body.targetHarvested === true ? { targetHarvested: true } : {}),
            ...(body.requireDisasterRedundant === true ? { requireDisasterRedundant: true } : {}),
            ...(trimStr(body.workspaceDir) ? { workspaceDir: trimStr(body.workspaceDir) } : {}),
            ...(trimStr(body.sessionBeacon) ? { sessionBeacon: trimStr(body.sessionBeacon) } : {}),
            ...(body.reuseSession === true ? { reuseSession: true } : {}),
            budget: parseWebBudget(body),
            attachment: Boolean(body.writeAttachment),
            attachmentParts: Boolean(body.writePartAttachments),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/decide') {
          rejectUnknownShapeKeys('/api/decide', new Set(['projectId', 'threadId', 'decision', 'targetStreamId', 'reason', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize']));
          const decision = reqBodyStr(body, 'decision');
          if (decision !== 'result_accepted' && decision !== 'result_rejected' && decision !== 'branch_abandoned') {
            throw new Error('/api/decide requires decision in result_accepted|result_rejected|branch_abandoned');
          }
          const decideThread = reqBodyStr(body, 'threadId');
          const decideTarget = reqBodyStr(body, 'targetStreamId');
          const decideReason = trimStr(body.reason) || '';
          const decideAuthText = `branch-lifecycle-decision:${decision}:${decideThread}:${decideTarget}:${decideReason}`;
          sendJson(res, 200, svc.decideBranchLifecycle({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: decideThread,
            decision,
            targetStreamId: decideTarget,
            reason: decideReason || undefined,
            confirmationProof: consumeWebChallengeProof(svc, body, decideAuthText),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/abdicate') {
          rejectUnknownShapeKeys('/api/abdicate', new Set(['projectId', 'threadId', 'successorStreamId', 'reason', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize']));
          const abdThread = reqBodyStr(body, 'threadId');
          const abdSuccessor = reqBodyStr(body, 'successorStreamId');
          const abdProbe = svc.engine.openExistingStore(reqBodyStr(body, 'projectId'), abdThread);
          let abdAuthText;
          try {
            const abdRow = abdProbe.getSpace(abdThread);
            if (!abdRow) throw new Error(`Thread ${abdThread} not found`);
            abdAuthText = `coordinator-abdication:${abdThread}:${abdRow.coordinator_lineage_id}:${abdSuccessor}:${abdRow.coordinator_epoch + 1}:${abdRow.journal_head_id ?? 'null'}`;
          } finally {
            abdProbe.close();
          }
          sendJson(res, 200, svc.abdicateCoordinator({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: abdThread,
            successorStreamId: abdSuccessor,
            reason: trimStr(body.reason) || undefined,
            confirmationProof: consumeWebChallengeProof(svc, body, abdAuthText),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/save-batch') {
          rejectUnknownShapeKeys('/api/save-batch', new Set(['projectId', 'threadId', 'items']));
          const batchItems = (Array.isArray(body.items) ? body.items : []).map((item, itemIndex) => {
            if (!item || typeof item !== 'object') throw new Error('save-batch items must be objects');
            const rec = item as Record<string, unknown>;
            const unknownKeys = Object.keys(rec).filter((key) => key !== 'source_label' && key !== 'raw_text');
            if (unknownKeys.length > 0) {
              throw new Error(`save-batch item #${itemIndex + 1} has unsupported field(s) ${unknownKeys.join(', ')}; consumed: source_label, raw_text — unknown fields fail closed (batch ceremony proofs are not yet wired; do not send confirm fields)`);
            }
            return {
              source_label: typeof rec.source_label === 'string' ? rec.source_label.trim() : '',
              raw_text: typeof rec.raw_text === 'string' ? rec.raw_text : '',
            };
          });
          sendJson(res, 200, svc.adoptInboxBatch({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            items: batchItems,
          }));
          return;
        }
        if (reqUrl.pathname === '/api/save') {
          if (body.fromHost === true) {
            if (typeof body.rawText === 'string' && body.rawText.trim()) {
              throw new Error('/api/save fromHost harvests from the host transcript store — rawText is silently meaningless in this shape; drop it or use the plain save shape');
            }
            const harvestAllowedKeys = new Set(['projectId', 'threadId', 'streamId', 'roots', 'maxEvents', 'host', 'fromHost']);
            const harvestExtras = Object.keys(body).filter((k) => !harvestAllowedKeys.has(k) && body[k] !== undefined && body[k] !== null && body[k] !== '');
            if (harvestExtras.length > 0) {
              throw new Error('/api/save fromHost harvests from the host transcript store — field(s) ' + harvestExtras.join(', ') + ' are silently meaningless in this shape (consumed: ' + [...harvestAllowedKeys].join(', ') + '); refusing to swallow shape parameters');
            }
            const hostProduct = trimStr(body.host);
            if (hostProduct) {
              const adapter = bundledHostAdapters().find(
                (a) => a.descriptor.identity.product === hostProduct || a.descriptor.descriptor_id === hostProduct,
              );
              if (!adapter) throw new Error(`No bundled host adapter matches host ${hostProduct}`);
              const route = evaluateExtensionRoute(adapter.descriptor, adapter.extension, {
                transcript_roots: adapter.transcript_roots,
                binary_name: adapter.binary_name,
              });
              if (!route.harvest_allowed) {
                throw new Error(`harvest route for host ${hostProduct} is closed: ${route.reasons.join('; ')}`);
              }
            }
            sendJson(res, 200, svc.saveFromHost({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              streamId: reqBodyStr(body, 'streamId'),
              roots: typeof body.roots === 'string' && body.roots.trim() ? splitRootList(body.roots.trim()) : undefined,
              maxEvents: typeof body.maxEvents === 'number' && Number.isInteger(body.maxEvents) && body.maxEvents > 0 ? body.maxEvents : undefined,
            }));
            return;
          }
          rejectUnknownShapeKeys('/api/save', new Set(['projectId', 'threadId', 'rawText', 'sourceLabel', 'streamId', 'expectedBaseAnchorId', 'hostWindowEpoch', 'ackBatchId', 'ackMessageIds', 'allowForeignCanonical', 'workspaceDir', 'confirmChallengeId', 'confirmContentSha256', 'confirmAuthorize', 'fromHost', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote', 'sessionBeacon', 'accountScope']));
          const rawText = String(body.rawText ?? '');
          const proof = consumeWebChallengeProof(svc, body, rawText);
          sendJson(res, 200, svc.saveUnified({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            rawText,
            sourceLabel: trimStr(body.sourceLabel),
            streamId: trimStr(body.streamId),
            expectedBaseAnchorId: trimStr(body.expectedBaseAnchorId),
            hostWindowEpoch: parseWebHostWindowEpoch(body.hostWindowEpoch),
            ackBatchId: trimStr(body.ackBatchId),
            ackMessageIds: Array.isArray(body.ackMessageIds)
              ? body.ackMessageIds.map(String)
              : undefined,
            allowForeignCanonical: body.allowForeignCanonical === true ? true : undefined,
            confirmationProof: proof,
            workspaceDir: trimStr(body.workspaceDir),
            ...readWebTranscriptOptions(body),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/reconcile/batch-pack') {
          rejectUnknownShapeKeys('/api/reconcile/batch-pack', new Set(['projectId', 'threadId', 'items', 'mainGoal', 'workspaceDir', 'perTurnLimit', 'writeAttachment', 'writePartAttachments', 'targetStreamId', 'newTargetStreamId']));
          const itemsRaw = Array.isArray(body.items) ? body.items : [];
          const items = itemsRaw.map((item, itemIndex) => {
            if (!item || typeof item !== 'object') throw new Error('batch items must be objects');
            const rec = item as Record<string, unknown>;
            const unknownItemKeys = Object.keys(rec).filter((key) => key !== 'source_label' && key !== 'raw_text');
            if (unknownItemKeys.length > 0) {
              throw new Error(`batch item #${itemIndex + 1} has unsupported field(s) ${unknownItemKeys.join(', ')}; consumed fields: source_label, raw_text — unknown fields fail closed instead of being silently dropped (xaudit5 r9)`);
            }
            return {
              source_label: typeof rec.source_label === 'string' ? rec.source_label.trim() : '',
              raw_text: typeof rec.raw_text === 'string' ? rec.raw_text : '',
            };
          });
          sendJson(res, 200, svc.reconcileBatchPack({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            items,
            mainGoal: trimStr(body.mainGoal),
            workspaceDir: trimStr(body.workspaceDir),
            budget: parseWebBudget(body),
            writeAttachment: Boolean(body.writeAttachment),
            writePartAttachments: Boolean(body.writePartAttachments),
            ...(trimStr(body.targetStreamId) ? { targetStreamId: trimStr(body.targetStreamId) } : {}),
            ...(trimStr(body.newTargetStreamId) ? { newTargetStreamId: trimStr(body.newTargetStreamId) } : {}),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/relay/prepare' || reqUrl.pathname === '/api/relay/commit') {
          const relayPrepareKeys = new Set(['projectId', 'threadId', 'items', 'briefs', 'sourceStreamIds', 'allowSingleSourceAbsorb', 'targetStreamId', 'newTargetStreamId', 'mainGoal', 'workspaceDir', 'perTurnLimit', 'writeAttachment', 'writePartAttachments']);
          const relayCommitKeys = new Set(['projectId', 'threadId', 'briefs', 'sourceStreamIds', 'targetStreamId', 'newTargetStreamId', 'packEnvelopeId', 'receiptRawText', 'mainGoal', 'requireDisasterRedundant', 'workspaceDir', 'perTurnLimit', 'writeAttachment', 'writePartAttachments', 'confirmChallengeId', 'confirmContentSha256', 'confirmedConflictTopics', 'confirmAllConflicts']);
          const relayAllowed = reqUrl.pathname === '/api/relay/prepare' ? relayPrepareKeys : relayCommitKeys;
          const relayExtras = Object.keys(body).filter((k) => !relayAllowed.has(k) && body[k] !== undefined && body[k] !== null && body[k] !== '');
          if (relayExtras.length > 0) {
            throw new Error(reqUrl.pathname + ': field(s) ' + relayExtras.join(', ') + ' are silently meaningless in this shape (consumed: ' + [...relayAllowed].filter((k) => k !== 'confirmedConflictTopics' && k !== 'confirmAllConflicts').join(', ') + ') — refusing to swallow shape parameters');
          }
          const relayItemsRaw = Array.isArray(body.items) ? body.items : [];
          const relayItems = relayItemsRaw.map((item) => {
            if (!item || typeof item !== 'object') throw new Error('relay items must be objects');
            const rec = item as Record<string, unknown>;
            return {
              source_label: typeof rec.source_label === 'string' ? rec.source_label.trim() : '',
              raw_text: typeof rec.raw_text === 'string' ? rec.raw_text : '',
            };
          });
          const relayBriefsRaw = Array.isArray(body.briefs) ? body.briefs : [];
          const relayBriefs = relayBriefsRaw.map((b, idx) => {
            if (!b || typeof b !== 'object') throw new Error('relay briefs must be objects');
            const rec = b as Record<string, unknown>;
            if (rec.actAsMain !== undefined) {
              throw new Error('relay compound gesture explicitly rejects actAsMain: per-position coordinator epoch ceremonies cannot embed in a single gesture; use the single-fork actAsMain path instead');
            }
            const allowedKeys = new Set(['taskBrief', 'workerStreamId', 'workspaceDir', 'grantId', 'permissionBoundary', 'expectedArtifacts', 'sessionBeacon', 'accountScope', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote']);
            const unknownKeys = Object.keys(rec).filter((k) => !allowedKeys.has(k));
            if (unknownKeys.length > 0) {
              throw new Error(`relay brief #${idx + 1} has unsupported field(s) ${unknownKeys.join(', ')}; shape parameters must not be silently dropped — supported: ${[...allowedKeys].join(', ')}`);
            }
            const taskBrief = typeof rec.taskBrief === 'string' ? rec.taskBrief : '';
            const stringArrayField = (name: string): string[] | undefined => {
              const value = rec[name];
              if (value === undefined) return undefined;
              if (!Array.isArray(value) || value.some((x) => typeof x !== 'string' || !x.trim())) {
                throw new Error(`relay briefs.${name} must be an array of non-empty strings`);
              }
              return value.map((x) => String(x).trim());
            };
            const optionalStringField = (name: string): string | undefined => {
              const value = rec[name];
              if (value === undefined) return undefined;
              if (typeof value !== 'string' || !value.trim()) throw new Error(`relay briefs.${name} must be a non-empty string`);
              return value.trim();
            };
            const workerStreamId = optionalStringField('workerStreamId');
            const workspaceDir = optionalStringField('workspaceDir');
            const grantId = optionalStringField('grantId');
            const permissionBoundary = stringArrayField('permissionBoundary');
            const expectedArtifacts = stringArrayField('expectedArtifacts');
            const sessionBeacon = optionalStringField('sessionBeacon');
            const accountScope = optionalStringField('accountScope');
            const transcriptFilePath = optionalStringField('transcriptFilePath');
            const machineHostname = optionalStringField('machineHostname');
            const machineFingerprint = optionalStringField('machineFingerprint');
            const cloudProvider = optionalStringField('cloudProvider');
            const remoteUri = optionalStringField('remoteUri');
            const hostSessionId = optionalStringField('hostSessionId');
            const uploadedTranscriptFilename = optionalStringField('uploadedTranscriptFilename');
            const transcriptNote = optionalStringField('transcriptNote');
            if (rec.uploadedTranscriptText !== undefined && (typeof rec.uploadedTranscriptText !== 'string' || !rec.uploadedTranscriptText.trim())) {
              throw new Error('relay briefs.uploadedTranscriptText must be a non-empty string');
            }
            const uploadedTranscriptText = typeof rec.uploadedTranscriptText === 'string' ? rec.uploadedTranscriptText : undefined;
            return {
              taskBrief,
              ...(workerStreamId ? { workerStreamId } : {}),
              ...(workspaceDir ? { workspaceDir } : {}),
              ...(grantId ? { grantId } : {}),
              ...(permissionBoundary ? { permissionBoundary } : {}),
              ...(expectedArtifacts ? { expectedArtifacts } : {}),
              ...(sessionBeacon ? { sessionBeacon } : {}),
              ...(accountScope ? { accountScope } : {}),
              ...(transcriptFilePath ? { transcriptFilePath } : {}),
              ...(machineHostname ? { machineHostname } : {}),
              ...(machineFingerprint ? { machineFingerprint } : {}),
              ...(cloudProvider ? { cloudProvider } : {}),
              ...(remoteUri ? { remoteUri } : {}),
              ...(hostSessionId ? { hostSessionId } : {}),
              ...(uploadedTranscriptText !== undefined ? { uploadedTranscriptText } : {}),
              ...(uploadedTranscriptFilename ? { uploadedTranscriptFilename } : {}),
              ...(transcriptNote ? { transcriptNote } : {}),
            };
          });
          if (reqUrl.pathname === '/api/relay/prepare') {
            const relaySources = Array.isArray(body.sourceStreamIds)
              ? body.sourceStreamIds.map((x) => String(x).trim()).filter(Boolean)
              : undefined;
            sendJson(res, 200, svc.relayPrepare({
              projectId: reqBodyStr(body, 'projectId'),
              threadId: reqBodyStr(body, 'threadId'),
              targetStreamId: trimStr(body.targetStreamId),
              newTargetStreamId: trimStr(body.newTargetStreamId),
              ...(relayItems.length > 0 ? { items: relayItems } : {}),
              ...(relaySources && relaySources.length > 0 ? { sourceStreamIds: relaySources } : {}),
              ...(body.allowSingleSourceAbsorb === true ? { allowSingleSourceAbsorb: true } : {}),
              briefs: relayBriefs,
              mainGoal: trimStr(body.mainGoal),
              workspaceDir: trimStr(body.workspaceDir),
              budget: parseWebBudget(body),
              writeAttachment: Boolean(body.writeAttachment),
              writePartAttachments: Boolean(body.writePartAttachments),
            }));
            return;
          }
          const relayReceipt = String(body.receiptRawText ?? '');
          if (body.confirmedConflictTopics !== undefined || body.confirmAllConflicts !== undefined) {
            throw new Error('relay commit rejects conflict-confirmation parameters: the mechanical-union draft structurally carries zero conflicts, so there is nothing to confirm — shape parameters must not be silently meaningless');
          }
          const relayProof = consumeWebChallengeProof(
            svc,
            body,
            reconcileAuthorizationContent(relayReceipt, undefined, undefined),
          );
          if (!relayProof) {
            throw new Error('relay commit requires a verified human confirmation challenge binding the exact signing document; the ceremony degrades to one-key confirm with zero conflicts but is never skipped');
          }
          const relayPackEnvelopeId = trimStr(body.packEnvelopeId);
          if (!relayPackEnvelopeId) {
            throw new Error('relay commit requires packEnvelopeId from relay prepare');
          }
          sendJson(res, 200, svc.relayCommit({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            packEnvelopeId: relayPackEnvelopeId,
            sourceStreamIds: Array.isArray(body.sourceStreamIds) ? body.sourceStreamIds.map(String) : [],
            targetStreamId: trimStr(body.targetStreamId),
            newTargetStreamId: trimStr(body.newTargetStreamId),
            receiptRawText: relayReceipt,
            confirmationProof: relayProof,
            mainGoal: trimStr(body.mainGoal),
            briefs: relayBriefs,
            requireDisasterRedundant: body.requireDisasterRedundant === true,
            budget: parseWebBudget(body),
            workspaceDir: trimStr(body.workspaceDir),
            writeAttachment: Boolean(body.writeAttachment),
            writePartAttachments: Boolean(body.writePartAttachments),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/lifecycle/observe') {
          rejectUnknownShapeKeys('/api/lifecycle/observe', new Set(['projectId', 'threadId', 'streamId', 'state', 'source', 'evidence']));
          sendJson(res, 200, svc.observeLifecycle({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            streamId: reqBodyStr(body, 'streamId'),
            state: reqBodyStr(body, 'state') as never,
            source: trimStr(body.source),
            ...(body.evidence && typeof body.evidence === 'object' && !Array.isArray(body.evidence)
              ? { evidence: body.evidence as Record<string, unknown> }
              : {}),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/lifecycle/status') {
          rejectUnknownShapeKeys('/api/lifecycle/status', new Set(['projectId', 'threadId', 'streamId']));
          sendJson(res, 200, svc.getLifecycleStatus(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId'), reqBodyStr(body, 'streamId')));
          return;
        }
        if (reqUrl.pathname === '/api/hotpath/open') {
          rejectUnknownShapeKeys('/api/hotpath/open', new Set(['projectId', 'threadId', 'resourceScope']));
          sendJson(res, 200, svc.openHotPathSession({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            resourceScope: reqBodyStr(body, 'resourceScope'),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/hotpath/record') {
          rejectUnknownShapeKeys('/api/hotpath/record', new Set(['projectId', 'threadId', 'resourceScope', 'tick', 'stateRootSha256', 'recordIds']));
          const recordIds = body.recordIds === undefined ? [] : body.recordIds;
          if (!Array.isArray(recordIds) || recordIds.some((id) => typeof id !== 'string')) {
            sendJson(res, 400, { error: 'recordIds must be an array of strings' });
            return;
          }
          svc.recordHotPathTransition({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            resourceScope: reqBodyStr(body, 'resourceScope'),
            tick: Number(body.tick),
            stateRootSha256: reqBodyStr(body, 'stateRootSha256'),
            recordIds,
          });
          sendJson(res, 200, { ok: true });
          return;
        }
        if (reqUrl.pathname === '/api/hotpath/checkpoint') {
          rejectUnknownShapeKeys('/api/hotpath/checkpoint', new Set(['projectId', 'threadId', 'streamId', 'resourceScope']));
          sendJson(res, 200, svc.commitHotPathCheckpoint({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            streamId: reqBodyStr(body, 'streamId'),
            resourceScope: reqBodyStr(body, 'resourceScope'),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/recover') {
          rejectUnknownShapeKeys('/api/recover', new Set(['projectId', 'threadId', 'streamId', 'recoveryStreamId', 'sourceAnchorId', 'reason']));
          sendJson(res, 200, svc.recoverStream({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            streamId: reqBodyStr(body, 'streamId'),
            recoveryStreamId: trimStr(body.recoveryStreamId),
            sourceAnchorId: trimStr(body.sourceAnchorId),
            reason: trimStr(body.reason),
          }));
          return;
        }
        if (reqUrl.pathname === '/api/harvest') {
          rejectUnknownShapeKeys('/api/harvest', new Set(['projectId', 'threadId', 'streamId', 'roots', 'maxEvents', 'host']));
          const hostProduct = trimStr(body.host);
          if (hostProduct) {
            const adapter = bundledHostAdapters().find(
              (a) => a.descriptor.identity.product === hostProduct || a.descriptor.descriptor_id === hostProduct,
            );
            if (!adapter) throw new Error(`No bundled host adapter matches host ${hostProduct}`);
            const route = evaluateExtensionRoute(adapter.descriptor, adapter.extension, {
              transcript_roots: adapter.transcript_roots,
              binary_name: adapter.binary_name,
            });
            if (!route.harvest_allowed) {
              throw new Error(`harvest route for host ${hostProduct} is closed: ${route.reasons.join('; ')}`);
            }
          }
          sendJson(res, 200, svc.harvestTranscript({
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            streamId: reqBodyStr(body, 'streamId'),
            roots: typeof body.roots === 'string' && body.roots.trim() ? splitRootList(body.roots.trim()) : undefined,
            maxEvents: typeof body.maxEvents === 'number' && Number.isInteger(body.maxEvents) && body.maxEvents > 0 ? body.maxEvents : undefined,
          }));
          return;
        }
        if (reqUrl.pathname === '/api/host/list') {
          sendJson(res, 200, bundledHostAdapters().map((a) => ({
            descriptor_id: a.descriptor.descriptor_id,
            product: a.descriptor.identity.product,
            binary: a.binary_name,
            transcript_roots: a.transcript_roots,
            validation: validateHostDescriptor(a.descriptor).valid ? 'valid' : 'invalid',
          })));
          return;
        }
        if (reqUrl.pathname === '/api/host/probe' || reqUrl.pathname === '/api/host/route') {
          const adapters = bundledHostAdapters();
          const product = trimStr(body.product);
          const selected = product
            ? adapters.filter((a) => a.descriptor.identity.product === product || a.descriptor.descriptor_id === product)
            : adapters;
          if (selected.length === 0) throw new Error(`No bundled host adapter matches product ${product}`);
          const reports = selected.map((a) => {
            const report = routeHostWithProbe(a.descriptor, {
              transcript_roots: a.transcript_roots,
              binary_name: a.binary_name,
            });
            return {
              descriptor_id: a.descriptor.descriptor_id,
              product: a.descriptor.identity.product,
              binary_found: report.probe?.binary_found ?? false,
              probe_details: report.probe?.details ?? [],
              decision: report.decision,
            };
          });
          sendJson(
            res,
            200,
            reqUrl.pathname === '/api/host/probe' ? reports.map(({ decision: _d, ...rest }) => rest) : reports,
          );
          return;
        }
        if (reqUrl.pathname === '/api/native-resume/describe' || reqUrl.pathname === '/api/native-resume/write') {
          rejectUnknownShapeKeys(
            reqUrl.pathname,
            reqUrl.pathname === '/api/native-resume/describe'
              ? new Set(['projectId', 'threadId', 'streamId', 'anchorId', 'targetPath', 'writeText', 'hostVersionFingerprint'])
              : new Set(['projectId', 'threadId', 'streamId', 'anchorId', 'targetPath', 'writeText', 'hostVersionFingerprint', 'operationConfirmChallengeId', 'operationConfirmContentSha256']),
          );
          const planInput = {
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            streamId: reqBodyStr(body, 'streamId'),
            anchorId: reqBodyStr(body, 'anchorId'),
            targetPath: reqBodyStr(body, 'targetPath'),
            writeText: typeof body.writeText === 'string' ? body.writeText : '',
            hostVersionFingerprint: reqBodyStr(body, 'hostVersionFingerprint'),
          };
          if (!planInput.writeText) throw new Error('writeText must be a non-empty string');
          const plan = svc.planNativeResume(planInput);
          if (reqUrl.pathname === '/api/native-resume/describe') {
            sendJson(res, 200, plan);
            return;
          }
          const operationProof = consumeWebChallengeProof(
            svc,
            body,
            plan.operation_text,
            'operationConfirmChallengeId',
            'operationConfirmContentSha256',
          );
          if (!operationProof) {
            throw new Error('native-resume write requires an operation confirmation challenge bound to the exact write plan');
          }
          sendJson(res, 200, svc.writeNativeResume({ ...planInput, confirmationProof: operationProof }));
          return;
        }
        if (reqUrl.pathname === '/api/profile/list') {
          sendJson(res, 200, svc.listDeploymentProfiles());
          return;
        }
        if (reqUrl.pathname === '/api/profile/status') {
          sendJson(res, 200, svc.getDeploymentProfile(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId')));
          return;
        }
        if (reqUrl.pathname === '/api/profile/set') {
          rejectUnknownShapeKeys('/api/profile/set', new Set(['projectId', 'threadId', 'profile']));
          const profile = reqBodyStr(body, 'profile');
          if (!['local-offline', 'online-consensus', 'shared-log-cloud-object'].includes(profile)) {
            throw new Error('profile must be local-offline, online-consensus, or shared-log-cloud-object');
          }
          const out = svc.setDeploymentProfile(
            reqBodyStr(body, 'projectId'),
            reqBodyStr(body, 'threadId'),
            profile as 'local-offline' | 'online-consensus' | 'shared-log-cloud-object',
          );
          sendJson(res, 200, {
            ...out,
            honesty_notice: profile === 'local-offline'
              ? 'local persistent authority'
              : 'selected backend is an in-memory simulation mirror, not a production distributed backend; Local-Offline remains persistent authority',
          });
          return;
        }
        if (reqUrl.pathname === '/api/profile/mirror') {
          rejectUnknownShapeKeys('/api/profile/mirror', new Set(['projectId', 'threadId']));
          sendJson(res, 200, svc.mirrorDeploymentProfile(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId')));
          return;
        }
        if (reqUrl.pathname === '/api/sync/export') {
          rejectUnknownShapeKeys('/api/sync/export', new Set(['projectId', 'threadId', 'outDir']));
          sendJson(res, 200, svc.exportSyncPackage(
            reqBodyStr(body, 'projectId'),
            reqBodyStr(body, 'threadId'),
            reqBodyStr(body, 'outDir'),
          ));
          return;
        }
        if (reqUrl.pathname === '/api/sync/import/describe' || reqUrl.pathname === '/api/sync/import') {
          rejectUnknownShapeKeys(
            reqUrl.pathname,
            reqUrl.pathname === '/api/sync/import/describe'
              ? new Set(['projectId', 'threadId', 'packageDir', 'trustedRootAuthorizationRefs'])
              : new Set(['projectId', 'threadId', 'packageDir', 'trustedRootAuthorizationRefs', 'operationConfirmChallengeId', 'operationConfirmContentSha256']),
          );
          const trustedRootAuthorizationRefs = Array.isArray(body.trustedRootAuthorizationRefs)
            ? body.trustedRootAuthorizationRefs.map((x) => String(x).trim()).filter(Boolean).sort()
            : [];
          const importParams = {
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            packageDir: reqBodyStr(body, 'packageDir'),
            trustedRootAuthorizationRefs,
          };
          const manifestPath = path.join(importParams.packageDir, 'sync-package.manifest.json');
          if (!fs.existsSync(manifestPath)) throw new Error('sync package manifest not found');
          const manifestBytes = fs.readFileSync(manifestPath);
          let closureSha256 = '';
          try {
            const manifest = JSON.parse(manifestBytes.toString('utf8')) as { closure_sha256?: unknown };
            closureSha256 = typeof manifest.closure_sha256 === 'string' ? manifest.closure_sha256 : '';
          } catch {
            throw new Error('sync package manifest is not valid JSON');
          }
          const authorizationText = renderOperationAuthorization({
            operation: 'offline_sync_import',
            project_id: importParams.projectId,
            thread_id: importParams.threadId,
            package_dir: importParams.packageDir,
            package_manifest_sha256: sha256Hex(manifestBytes),
            package_closure_sha256: closureSha256,
            trusted_root_authorization_refs: trustedRootAuthorizationRefs,
          });
          if (reqUrl.pathname === '/api/sync/import/describe') {
            sendJson(res, 200, {
              authorization_text: authorizationText,
              content_sha256: sha256Hex(normalizeConfirmationText(authorizationText)),
            });
            return;
          }
          const operationProof = consumeWebChallengeProof(
            svc,
            body,
            authorizationText,
            'operationConfirmChallengeId',
            'operationConfirmContentSha256',
          );
          if (!operationProof) {
            throw new Error('sync import requires an operation confirmation challenge bound to the exact package and trust-root decision');
          }
          sendJson(res, 200, svc.importSyncPackage(
            importParams.projectId,
            importParams.threadId,
            importParams.packageDir,
            importParams.trustedRootAuthorizationRefs,
          ));
          return;
        }
        if (reqUrl.pathname === '/api/disaster/status') {
          sendJson(res, 200, svc.getDisasterStatus(reqBodyStr(body, 'projectId'), reqBodyStr(body, 'threadId')));
          return;
        }
        if (reqUrl.pathname === '/api/disaster/verify' || reqUrl.pathname === '/api/disaster/drill') {
          rejectUnknownShapeKeys(reqUrl.pathname, new Set(['projectId', 'threadId', 'packageDir', 'replicaIdentity', 'replicaChannel']));
          const params = {
            projectId: reqBodyStr(body, 'projectId'),
            threadId: reqBodyStr(body, 'threadId'),
            packageDir: reqBodyStr(body, 'packageDir'),
            replicaIdentity: reqBodyStr(body, 'replicaIdentity'),
            replicaChannel: reqBodyStr(body, 'replicaChannel'),
          };
          sendJson(
            res,
            200,
            reqUrl.pathname === '/api/disaster/verify'
              ? svc.verifyDisasterReplica(params)
              : svc.drillDisasterReplica(params),
          );
          return;
        }
        if (reqUrl.pathname === '/api/migrate') {
          rejectUnknownShapeKeys('/api/migrate', new Set(['kind', 'projectId', 'threadId', 'outDir']));
          const kind = reqBodyStr(body, 'kind');
          if (kind !== 'consensus' && kind !== 'shared-log') {
            throw new Error('migration kind must be consensus or shared-log');
          }
          sendJson(res, 200, runProfileMigrationDrill(
            svc,
            kind,
            reqBodyStr(body, 'projectId'),
            reqBodyStr(body, 'threadId'),
            reqBodyStr(body, 'outDir'),
          ));
          return;
        }
        if (reqUrl.pathname === '/api/shutdown') {
          sendJson(res, 200, { closing: true });
          void close();
          return;
        }

        sendJson(res, 404, { error: `Unknown endpoint ${reqUrl.pathname}` });
      } catch (err) {
        sendJson(res, 400, serializeShellError(err));
      }
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });

  const close = () =>
    new Promise<void>((resolve) => {
      if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = undefined;
      }
      server.close(() => resolve());
      server.closeAllConnections?.();
    });

  const resetIdleTimer = () => {
    if (idleTimer) clearTimeout(idleTimer);
    if (idleMs > 0) {
      idleTimer = setTimeout(() => {
        void close();
      }, idleMs);
      idleTimer.unref();
    }
  };

  server.keepAliveTimeout = 60_000;
  server.headersTimeout = 65_000;

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      serverPort = (server.address() as AddressInfo).port;
      resetIdleTimer();
      resolve();
    });
  });

  // Unused hash helper guard for content confirmation previews
  void sha256Hex;

  return {
    url: `http://localhost:${serverPort}/?token=${token}`,
    port: serverPort,
    token,
    close,
  };
}
