// TypeScript conformance adapter: runs the Tymeline conformance scenarios
// through @tymeline/sdk and prints JSON results [{id,name,status,detail}].
// Invoked by conformance/run_conformance.py with a config file argument.
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID, randomBytes, createHash } from "node:crypto";
import { createServer } from "node:http";
import {
 TymelineClient,
 TymelineHandoverValidationError,
 parseWebhookEvent,
 verifyWebhookSignature,
} from "@tymeline/sdk";

const cfg = JSON.parse(readFileSync(process.argv[2], "utf8"));
const TOKEN = randomUUID().slice(0, 10);
const SECTIONS = {
 Action: "Conformance action.", Reason: "Conformance.",
 Execution: "Ran the scenario.", Outcome: "Recorded.",
 Decisions: "None", "Outstanding actions": "None",
 "Next agent instructions": "Continue.",
};
const results = [];
const state = {};

function check(cond, detail) {
 if (!cond) throw new Error(detail);
}

async function scenario(id, name, fn) {
 try {
  await fn();
  results.push({ id, name, status: "pass", detail: "" });
 } catch (err) {
  if (err?.skip) {
   results.push({ id, name, status: "skipped", detail: err.skip });
  } else {
   results.push({ id, name, status: "fail", detail: String(err?.message ?? err) });
  }
 }
}

function skipScenario(reason) {
 const err = new Error(reason);
 err.skip = reason;
 throw err;
}

function client(key, agentId, extra = {}) {
 return new TymelineClient({
  baseUrl: cfg.base_url, apiKey: key, agentId,
  spoolPath: join(mkdtempSync(join(tmpdir(), "tymeline-conf-ts-")), "spool.jsonl"),
  maxRetries: 1, ...extra,
 });
}

const agent = client(cfg.agent_key, cfg.agent_id);
const agentB = client(cfg.agent_b_key, cfg.agent_b_id);

async function rawReq(method, path, key, body, params) {
 const url = new URL(cfg.base_url + path);
 for (const [k, v] of Object.entries(params ?? {})) url.searchParams.set(k, v);
 const resp = await fetch(url, {
  method,
  headers: { ...(key ? { "X-API-Key": key } : {}), "Content-Type": "application/json" },
  body: body ? JSON.stringify(body) : undefined,
 });
 return { status: resp.status, body: await resp.json().catch(() => ({})) };
}

// -- identity helpers (raw REST + OAuth; mirrors run_conformance.py) --

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function uid(prefix) {
 return `${prefix}-ts-${TOKEN}-${randomUUID().slice(0, 6)}`;
}

async function jreq(method, base, path, { key, bearer, body, params } = {}) {
 const url = new URL(base + path);
 for (const [k, v] of Object.entries(params ?? {})) url.searchParams.set(k, v);
 const resp = await fetch(url, {
  method,
  headers: {
   ...(key ? { "X-API-Key": key } : {}),
   ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
   "Content-Type": "application/json",
   "Idempotency-Key": randomUUID(),
  },
  body: body !== undefined ? JSON.stringify(body) : undefined,
 });
 return { status: resp.status, body: await resp.json().catch(() => ({})),
      headers: resp.headers };
}

async function createAgent(base, humanKey, agentId,
              scopes = ["read", "write"], projectScopes) {
 const body = { agent_id: agentId, kind: "agent", scopes };
 if (projectScopes) body.project_scopes = projectScopes;
 let r = await jreq("POST", base, "/v1/agents", { key: humanKey, body });
 if (![200, 201].includes(r.status) && [400, 422].includes(r.status)) {
  for (const alt of [{ id: agentId, kind: "agent", scopes },
            { principal_id: agentId, kind: "agent", scopes },
            { agent_id: agentId }]) {
   r = await jreq("POST", base, "/v1/agents", { key: humanKey, body: alt });
   if ([200, 201].includes(r.status)) break;
  }
 }
 check([200, 201].includes(r.status),
    `create agent ${agentId} -> ${r.status}: ${JSON.stringify(r.body)}`);
 return r;
}

function issueKey(base, humanKey, agentId, scopes, projects, projectScopes) {
 const body = { scopes };
 if (projects) body.projects = projects;
 if (projectScopes) body.project_scopes = projectScopes;
 return jreq("POST", base, `/v1/agents/${agentId}/keys`, { key: humanKey, body });
}

async function mustIssue(base, humanKey, agentId, scopes, projects, projectScopes) {
 const r = await issueKey(base, humanKey, agentId, scopes, projects, projectScopes);
 check([200, 201].includes(r.status),
    `issue key ${scopes} for ${agentId} -> ${r.status}: ${JSON.stringify(r.body)}`);
 const keyId = r.body.key_id ?? r.body.id;
 const apiKey = r.body.api_key ?? r.body.key ?? r.body.secret;
 check(keyId, `key issuance lacks key_id: ${JSON.stringify(r.body)}`);
 check(apiKey, `key issuance lacks api_key: ${JSON.stringify(r.body)}`);
 return { keyId, apiKey };
}

function writeEvent(base, key, agentId, project, title, sessionId, sections) {
 return jreq("POST", base, "/v1/events", { key, body: {
  project_id: project, agent_id: agentId, title,
  sections: sections ?? SECTIONS, type: "timeline_event",
  status: "completed", sensitivity: "normal", session_id: sessionId ?? null,
 }});
}

async function mustWrite(base, key, agentId, project, title, sessionId, sections) {
 const r = await writeEvent(base, key, agentId, project, title, sessionId, sections);
 check([200, 201].includes(r.status),
    `write '${title}' as ${agentId} -> ${r.status}: ${JSON.stringify(r.body)}`);
 return r.body.tymeline_id;
}

function propose(base, key, sourceId) {
 return jreq("POST", base, "/v1/promotions", { key, body: {
  source_ids: [sourceId], target_file: "CROSS_PROJECT_MEMORY.md",
  reason: "conformance identity" }});
}

function getState(base, project, key, bearer) {
 return jreq("GET", base, `/v1/projects/${project}/state`, { key, bearer });
}

async function mcpProbe(bearer) {
 const resp = await fetch(`${cfg.mcp_base_url}/mcp`, {
  method: "POST",
  headers: { Authorization: `Bearer ${bearer}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
 });
 return resp.status;
}

function oauthGuard() {
 if (cfg.oauth_error) {
  throw new Error(`OAuth provisioning failed in spawn mode: ${cfg.oauth_error}`);
 }
 if (!cfg.oauth) skipScenario("needs spawn-mode OAuth provisioning");
}

async function oauthAuthorize(scope, password) {
 const oauth = cfg.oauth;
 const verifier = randomBytes(48).toString("base64url");
 const challenge = createHash("sha256").update(verifier).digest("base64url");
 const state = randomUUID().slice(0, 12);
 const params = new URLSearchParams({
  response_type: "code", client_id: oauth.client_id,
  redirect_uri: oauth.redirect_uri, scope, state,
  code_challenge: challenge, code_challenge_method: "S256" });
 const page = await fetch(`${cfg.base_url}/oauth/authorize?${params}`);
 const text = await page.text();
 check(page.status === 200, `GET /oauth/authorize -> ${page.status}`);
 check(text.toLowerCase().includes("<form")
    && text.toLowerCase().includes("password"),
    "GET /oauth/authorize did not return an HTML login form");
 const form = new URLSearchParams({
  username: oauth.username, password: password ?? oauth.password,
  client_id: oauth.client_id, redirect_uri: oauth.redirect_uri,
  code_challenge: challenge, code_challenge_method: "S256",
  scope, state, approve: "yes" });
 const resp = await fetch(`${cfg.base_url}/oauth/authorize`, {
  method: "POST", redirect: "manual",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: form.toString() });
 return { resp, verifier, state };
}

function codeFromRedirect(resp, state) {
 check([301, 302, 303, 307, 308].includes(resp.status),
    `POST /oauth/authorize -> ${resp.status}, expected redirect with code`);
 const loc = resp.headers.get("location") ?? "";
 const qs = new URL(loc).searchParams;
 check(qs.get("code"), `authorize redirect lacks code: ${loc}`);
 check(qs.get("state") === state, `authorize redirect state mismatch: ${loc}`);
 return qs.get("code");
}

async function oauthToken(formFields) {
 const resp = await fetch(`${cfg.base_url}/oauth/token`, {
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(formFields).toString() });
 return { status: resp.status, body: await resp.json().catch(() => ({})) };
}

function oauthExchange(code, verifier) {
 return oauthToken({ grant_type: "authorization_code", code,
  code_verifier: verifier, redirect_uri: cfg.oauth.redirect_uri,
  client_id: cfg.oauth.client_id });
}

function oauthRefresh(refreshToken) {
 return oauthToken({ grant_type: "refresh_token",
  refresh_token: refreshToken, client_id: cfg.oauth.client_id });
}

async function oauthFull(scope) {
 const { resp, verifier, state } = await oauthAuthorize(scope);
 const code = codeFromRedirect(resp, state);
 const tok = await oauthExchange(code, verifier);
 check(tok.status === 200, `POST /oauth/token -> ${tok.status}: ${JSON.stringify(tok.body)}`);
 check(tok.body.access_token && tok.body.refresh_token,
    `token response lacks tokens: ${JSON.stringify(tok.body)}`);
 if (tok.body.token_type != null) {
  check(String(tok.body.token_type).toLowerCase() === "bearer",
     `token_type is not Bearer: ${tok.body.token_type}`);
 }
 return tok.body;
}

await scenario("C01", "auth: missing/forged key -> 401 + error model", async () => {
 const r = await rawReq("GET", `/v1/projects/${cfg.project}/state`, null);
 check(r.status === 401, `expected 401 got ${r.status}`);
 check("code" in r.body && "message" in r.body && "request_id" in r.body,
    "error model missing");
 const forged = await rawReq("GET", `/v1/projects/${cfg.project}/state`, "tym_forged");
 check(forged.status === 401, "forged key accepted (negative control)");
});

await scenario("C02", "scope: read-only key cannot write", async () => {
 const ro = client(cfg.readonly_key, cfg.readonly_id, { spoolPath: false });
 let status = 0;
 try {
  await ro.remember({ projectId: cfg.project, type: "timeline_event",
            sections: SECTIONS, title: "Readonly attempt" });
 } catch (err) { status = err.status; }
 check(status === 403, `expected 403 got ${status}`);
});

await scenario("C03", "binding: agent_id must match key principal", async () => {
 const spoof = client(cfg.agent_key, cfg.agent_b_id, { spoolPath: false });
 let status = 0;
 try {
  await spoof.remember({ projectId: cfg.project, type: "timeline_event",
              sections: SECTIONS, title: "Spoof attempt" });
 } catch (err) { status = err.status; }
 check(status === 403, `expected 403 got ${status}`);
});

await scenario("C04", "write/recall round-trip with checksum + provenance", async () => {
 const ack = await agent.remember({
  projectId: cfg.project, type: "timeline_event", title: "TS roundtrip",
  sections: { ...SECTIONS, Action: `Roundtrip token ${TOKEN}.` },
 });
 state.tid = ack.tymeline_id;
 const rec = await agent.recall(state.tid);
 check(rec.sections.Action === `Roundtrip token ${TOKEN}.`, "sections differ");
 check(Boolean(rec.frontmatter.content_sha256), "no content_sha256");
 check(Boolean(rec.path), "no provenance path");
});

await scenario("C05", "idempotency: duplicate key -> one record", async () => {
 const key = `conf-ts-idem-${TOKEN}`;
 const a = await agent.remember({ projectId: cfg.project, type: "timeline_event",
  sections: SECTIONS, title: "Idempotency probe", idempotencyKey: key });
 const b = await agent.remember({ projectId: cfg.project, type: "timeline_event",
  sections: SECTIONS, title: "Idempotency probe", idempotencyKey: key });
 check(a.tymeline_id === b.tymeline_id, "second record created");
 check(b.duplicate === true, "second ack not duplicate");
});

await scenario("C06", "search returns provenance", async () => {
 const { results: hits } = await agent.searchMemory(TOKEN, { projectId: cfg.project });
 const hit = hits.find((h) => h.tymeline_id === state.tid);
 check(hit, "record not found by search");
 check(Boolean(hit.path && hit.provenance), "hit lacks provenance");
});

await scenario("C07", "approval gate: agent cannot approve, human can", async () => {
 const ack = await agent.remember({ projectId: cfg.project, type: "timeline_event",
  title: "Promotion candidate", sensitivity: "sensitive",
  sections: { ...SECTIONS, Action: `Global pattern ${TOKEN}.` } });
 const prop = await agent.proposePromotion([ack.tymeline_id],
  "CROSS_PROJECT_MEMORY.md", "conformance");
 const approvalId = prop.id;
 const attempt = await rawReq("POST", `/v1/approvals/${approvalId}/approve`,
  cfg.agent_key, { reason: "agent attempt" });
 check(attempt.status === 403, `agent approve got ${attempt.status}`);
 const decided = await rawReq("POST", `/v1/approvals/${approvalId}/approve`,
  cfg.human_key, { reason: "reviewed" });
 check(decided.status === 200, `human approve got ${decided.status}`);
});

await scenario("C08", "handover continuity across agents", async () => {
 const marker = `CONF-TASK-${TOKEN}`;
 await agent.remember({ projectId: cfg.project, type: "timeline_event",
  title: "Continuity source", sessionId: `SES-CONF-${TOKEN}`,
  sections: { ...SECTIONS, "Outstanding actions": marker } });
 await agent.createHandover(cfg.project, `SES-CONF-${TOKEN}`);
 const brief = await agentB.getBriefing(cfg.project);
 check(brief.outstanding_actions.some((o) => o.text === marker),
    "second agent briefing lacks outstanding action");
});

await scenario("C09", "briefing shape", async () => {
 const brief = await agent.getBriefing(cfg.project);
 for (const f of ["decisions_in_force", "outstanding_actions", "blockers",
          "stale", "generated_from", "recommended_next_action"]) {
  check(f in brief, `briefing missing ${f}`);
 }
});

await scenario("C10", "verify reports ok", async () => {
 const report = await agent.verify();
 check(report.ok === true, `verify not ok: ${JSON.stringify(report)}`);
});

await scenario("C11", "validation error model (422)", async () => {
 let status = 0;
 try {
  await agent.remember({ projectId: cfg.project, type: "timeline_event",
   sections: SECTIONS, title: "Invalid status", status: "not-a-status" });
 } catch (err) { status = err.status; }
 check(status === 422, `expected 422 got ${status}`);
});

await scenario("C12", "timeline cursor pagination", async () => {
 for (let i = 0; i < 3; i++) {
  await agent.remember({ projectId: cfg.project, type: "timeline_event",
   sections: SECTIONS, title: `Pagination filler ${i} ${TOKEN}` });
 }
 const p1 = await agent.getTimeline(cfg.project, { limit: 2 });
 check(p1.items.length === 2 && p1.next_cursor, "first page wrong");
 const p2 = await agent.getTimeline(cfg.project, { limit: 2, cursor: p1.next_cursor });
 const overlap = p2.items.some((i) => p1.items.some((j) => j.tymeline_id === i.tymeline_id));
 check(!overlap, "pages overlap");
});

await scenario("C14", "SDK redaction: secrets never persist", async () => {
 const secret = "sk-conformance1234567890abcdef";
 const ack = await agent.remember({ projectId: cfg.project, type: "timeline_event",
  title: "Redaction probe",
  sections: { ...SECTIONS, Execution: `Deployed with ${secret} inline.` } });
 const rec = await agent.recall(ack.tymeline_id);
 const blob = JSON.stringify(rec);
 check(!blob.includes(secret), "secret persisted");
 check(blob.includes("REDACTED"), "redaction marker missing");
});

await scenario("C15", "SDK offline spool replay (exactly once)", async () => {
 const spoolPath = join(mkdtempSync(join(tmpdir(), "tymeline-conf-ts-off-")), "spool.jsonl");
 const marker = `OFFLINE-${TOKEN}`;
 const dead = client(cfg.agent_key, cfg.agent_id,
  { baseUrl: "http://127.0.0.1:9", spoolPath, maxRetries: 0, timeoutMs: 1000 });
 const ack = await dead.remember({ projectId: cfg.project, type: "timeline_event",
  title: "Offline write", sections: { ...SECTIONS, Action: marker } });
 check(ack.spooled === true, `not spooled: ${JSON.stringify(ack)}`);
 const live = client(cfg.agent_key, cfg.agent_id, { spoolPath });
 const report = await live.flushSpool();
 check(report.replayed === 1 && report.remaining === 0,
    `flush wrong: ${JSON.stringify(report)}`);
 const again = await live.flushSpool();
 check(again.replayed === 0, "second flush duplicated");
 const { results: hits } = await live.searchMemory(marker, { projectId: cfg.project });
 check(hits.length === 1, `expected 1 replayed record got ${hits.length}`);
});

// -- identity scenarios (C16-C22), mirroring run_conformance.py ------

await scenario("C16", "scope matrix: promote human-only; promote-propose local default vs hosted explicit", async () => {
 if (cfg.hosted_error) throw new Error(`hosted vault provisioning failed: ${cfg.hosted_error}`);
 if (!cfg.hosted_base_url) skipScenario("needs spawn mode (hosted vault)");
 const base = cfg.base_url, human = cfg.human_key;
 const attempt = await jreq("POST", base, "/v1/agents",
  { key: cfg.agent_key, body: { agent_id: uid("c16-nope"), kind: "agent" } });
 check(attempt.status === 403, `agent creating an agent -> ${attempt.status}, expected 403`);
 const aid = uid("c16-agent");
 await createAgent(base, human, aid);
 const listing = await jreq("GET", base, "/v1/agents", { key: human });
 check(listing.status === 200, `GET /v1/agents -> ${listing.status}`);
 const entries = Array.isArray(listing.body) ? listing.body : listing.body.agents ?? [];
 check(entries.some((e) => (e.agent_id ?? e.id ?? e.principal_id) === aid),
    `created agent ${aid} missing from GET /v1/agents`);
 const selfIssue = await issueKey(base, cfg.agent_key, aid, ["read"]);
 check(selfIssue.status === 403, `agent issuing a key -> ${selfIssue.status}, expected 403`);
 const refused = await issueKey(base, human, aid, ["read", "write", "promote"]);
 check(refused.status === 403, `promote issuance to agent -> ${refused.status}, expected 403`);
 const { apiKey: wkey } = await mustIssue(base, human, aid, ["read", "write"]);
 const tid = await mustWrite(base, wkey, aid, cfg.project, "C16 local source");
 const prop = await propose(base, wkey, tid);
 check(prop.status === 201,
    `local write-key propose -> ${prop.status}, expected 201 (local promote-propose default grant)`);
 const aid2 = uid("c16-agent2");
 await createAgent(base, human, aid2, ["read", "write", "promote-propose"]);
 const { apiKey: pkey } = await mustIssue(base, human, aid2, ["read", "write", "promote-propose"]);
 const tid2 = await mustWrite(base, pkey, aid2, cfg.project, "C16 local explicit source");
 check((await propose(base, pkey, tid2)).status === 201,
    "local explicit promote-propose propose failed");
 const hbase = cfg.hosted_base_url, hhuman = cfg.hosted_human_key;
 const haid = uid("c16-hosted");
 await createAgent(hbase, hhuman, haid, ["read", "write", "promote-propose"]);
 const hrefused = await issueKey(hbase, hhuman, haid, ["read", "write", "promote"]);
 check(hrefused.status === 403,
    `hosted promote issuance to agent -> ${hrefused.status}, expected 403`);
 const { apiKey: hwkey } = await mustIssue(hbase, hhuman, haid, ["read", "write"]);
 const htid = await mustWrite(hbase, hwkey, haid, cfg.project, "C16 hosted source");
 const hprop = await propose(hbase, hwkey, htid);
 check(hprop.status === 403,
    `hosted write-only propose -> ${hprop.status}, expected 403 (explicit promote-propose grant only)`);
 const { apiKey: hpkey } = await mustIssue(hbase, hhuman, haid, ["read", "write", "promote-propose"]);
 const htid2 = await mustWrite(hbase, hpkey, haid, cfg.project, "C16 hosted explicit source");
 check((await propose(hbase, hpkey, htid2)).status === 201,
    "hosted explicit promote-propose propose failed");
});

await scenario("C17", "key rotation: old key works in grace, 401 after", async () => {
 const base = cfg.base_url, human = cfg.human_key;
 const aid = uid("c17-agent");
 await createAgent(base, human, aid);
 const { keyId: kid1, apiKey: k1 } = await mustIssue(base, human, aid, ["read", "write"]);
 check((await getState(base, cfg.project, k1)).status === 200, "pre-rotation key does not work");
 const t0 = Date.now();
 const rot = await jreq("POST", base, `/v1/agents/${aid}/keys/${kid1}/rotate`,
  { key: human, body: { grace_seconds: 2 } });
 check([200, 201].includes(rot.status), `rotate -> ${rot.status}: ${JSON.stringify(rot.body)}`);
 const k2 = rot.body.api_key ?? rot.body.key ?? rot.body.secret;
 const kid2 = rot.body.key_id ?? rot.body.id;
 check(k2 && k2 !== k1, "rotation did not return a distinct new key");
 check(kid2 && kid2 !== kid1, "rotation did not return a new key_id");
 check((await getState(base, cfg.project, k1)).status === 200, "old key rejected during grace");
 check((await getState(base, cfg.project, k2)).status === 200, "new key rejected during grace");
 const wait = t0 + 3000 - Date.now();
 if (wait > 0) await sleep(wait);
 check((await getState(base, cfg.project, k1)).status === 401,
    "old key still accepted after grace expired");
 check((await getState(base, cfg.project, k2)).status === 200,
    "new key rejected after grace expired");
});

await scenario("C18", "revocation immediacy: revoked key 401 within 1s (REST + MCP HTTP)", async () => {
 if (cfg.mcp_error) throw new Error(`MCP HTTP server failed to start: ${cfg.mcp_error}`);
 const base = cfg.base_url, human = cfg.human_key;
 const aid = uid("c18-agent");
 await createAgent(base, human, aid);
 const { keyId: kid, apiKey: key } = await mustIssue(base, human, aid, ["read", "write"]);
 check((await getState(base, cfg.project, key)).status === 200, "fresh key does not work");
 if (cfg.mcp_base_url) {
  check((await mcpProbe(key)) !== 401, "MCP HTTP rejected a live key (401)");
 }
 const dele = await jreq("DELETE", base, `/v1/agents/${aid}/keys/${kid}`, { key: human });
 check([200, 204].includes(dele.status), `DELETE key -> ${dele.status}: ${JSON.stringify(dele.body)}`);
 const t0 = Date.now();
 const resp = await getState(base, cfg.project, key);
 const elapsed = Date.now() - t0;
 check(resp.status === 401, `revoked key REST -> ${resp.status}, expected 401`);
 check(elapsed < 1000, `revocation took ${elapsed}ms to take effect`);
 const w = await writeEvent(base, key, aid, cfg.project, "C18 revoked write");
 check(w.status === 401, `revoked key write -> ${w.status}, expected 401`);
 if (cfg.mcp_base_url) {
  check((await mcpProbe(key)) === 401, "revoked key MCP HTTP did not return 401");
 }
});

await scenario("C19", "per-project scopes: project A key cannot touch project B", async () => {
 if (!cfg.spawn_mode) skipScenario("needs spawn-mode second project");
 const base = cfg.base_url, human = cfg.human_key;
 const projA = cfg.project, projB = cfg.project_b;
 const markerB = `C19-B-${TOKEN}-${randomUUID().slice(0, 6)}`;
 const tidB = await mustWrite(base, cfg.agent_b_key, cfg.agent_b_id, projB,
  "C19 project B record", null, { ...SECTIONS, Action: markerB });
 const aid = uid("c19-agent");
 await createAgent(base, human, aid);
 const { apiKey: key } = await mustIssue(base, human, aid, ["read", "write"], [projA]);
 const tidA = await mustWrite(base, key, aid, projA, "C19 project A record");
 check((await getState(base, projA, key)).status === 200,
    "scoped key cannot read its own project");
 check((await jreq("GET", base, `/v1/events/${tidA}`, { key })).status === 200,
    "scoped key cannot recall its own project's record");
 const w = await writeEvent(base, key, aid, projB, "C19 cross-project write");
 check(w.status === 403, `scoped write to project B -> ${w.status}, expected 403`);
 check((await getState(base, projB, key)).status === 403,
    "scoped key read project B state");
 check((await jreq("GET", base, `/v1/projects/${projB}/timeline`, { key })).status === 403,
    "scoped key read project B timeline");
 check((await jreq("GET", base, `/v1/events/${tidB}`, { key })).status === 403,
    "scoped key recalled a project B record");
 const scopedSearch = await jreq("GET", base, "/v1/search",
  { key, params: { q: markerB, project_id: projB } });
 check(scopedSearch.status === 403,
    `scoped search in project B -> ${scopedSearch.status}, expected 403`);
 const leak = await jreq("GET", base, "/v1/search", { key, params: { q: markerB } });
 check(leak.status === 200, `unfiltered search -> ${leak.status}`);
 check(!(leak.body.results ?? []).some((r) => r.tymeline_id === tidB),
    "unfiltered search leaked a project B record");
 const aid2 = uid("c19-ps-agent");
 const ps = { [projA]: ["read", "write"], [projB]: ["read"] };
 await createAgent(base, human, aid2, ["read", "write"], ps);
 const resp = await issueKey(base, human, aid2, ["read", "write"], null, ps);
 if (![200, 201].includes(resp.status)) return; // variant not feasible on this server
 const pskey = resp.body.api_key ?? resp.body.key ?? resp.body.secret;
 check(pskey, `project_scopes issuance lacks api_key: ${JSON.stringify(resp.body)}`);
 check((await getState(base, projB, pskey)).status === 200,
    "project_scopes key cannot read project B");
 const wb = await writeEvent(base, pskey, aid2, projB, "C19 ps B write");
 check(wb.status === 403,
    `project_scopes write to read-only project B -> ${wb.status}, expected 403`);
 await mustWrite(base, pskey, aid2, projA, "C19 ps A write");
});

await scenario("C20", "OAuth PKCE flow: wrong verifier rejected, refresh rotation + reuse revokes family", async () => {
 oauthGuard();
 if (cfg.mcp_error) throw new Error(`MCP HTTP server failed to start: ${cfg.mcp_error}`);
 const scope = "read write promote";
 const bad = await oauthAuthorize(scope, "wrong-password-xyz");
 const loc = bad.resp.headers.get("location") ?? "";
 check(!([301, 302, 303, 307, 308].includes(bad.resp.status) && loc.includes("code=")),
    "wrong password issued an authorization code");
 const first = await oauthAuthorize(scope);
 const code1 = codeFromRedirect(first.resp, first.state);
 const wrong = await oauthExchange(code1, `wrong-verifier-${"x".repeat(40)}`);
 check([400, 401].includes(wrong.status),
    `wrong verifier -> ${wrong.status}, expected 400/401`);
 check(!wrong.body.access_token, "wrong verifier yielded an access token");
 const second = await oauthAuthorize(scope);
 const code = codeFromRedirect(second.resp, second.state);
 const tokResp = await oauthExchange(code, second.verifier);
 check(tokResp.status === 200, `token exchange -> ${tokResp.status}: ${JSON.stringify(tokResp.body)}`);
 const tok = tokResp.body;
 check(tok.access_token && tok.refresh_token,
    `token response lacks access/refresh token: ${JSON.stringify(tok)}`);
 const reuse = await oauthExchange(code, second.verifier);
 check([400, 401].includes(reuse.status),
    `authorization code reuse -> ${reuse.status}, expected 400/401`);
 const r = await getState(cfg.base_url, cfg.project, null, tok.access_token);
 check(r.status === 200, `OAuth bearer on REST -> ${r.status}`);
 if (cfg.mcp_base_url) {
  check((await mcpProbe(tok.access_token)) !== 401,
     "OAuth bearer rejected by MCP HTTP (401)");
 }
 const r2 = await oauthRefresh(tok.refresh_token);
 check(r2.status === 200, `refresh -> ${r2.status}: ${JSON.stringify(r2.body)}`);
 const tok2 = r2.body;
 check(tok2.refresh_token && tok2.refresh_token !== tok.refresh_token,
    "refresh did not rotate the refresh token");
 check(tok2.access_token, "refresh response lacks access token");
 const reuseR = await oauthRefresh(tok.refresh_token);
 check([400, 401].includes(reuseR.status),
    `refresh-token reuse -> ${reuseR.status}, expected 400/401`);
 const after = await oauthRefresh(tok2.refresh_token);
 check([400, 401].includes(after.status),
    `refresh after reuse -> ${after.status}, expected 400/401 (token family revoked)`);
});

await scenario("C21", "OAuth promote: human token approves, agent key cannot", async () => {
 oauthGuard();
 const base = cfg.base_url;
 const tid = await mustWrite(base, cfg.agent_key, cfg.agent_id, cfg.project,
               "C21 promotion candidate");
 const prop = await propose(base, cfg.agent_key, tid);
 check(prop.status === 201, `agent propose -> ${prop.status}: ${JSON.stringify(prop.body)}`);
 const approvalId = prop.body.id ?? prop.body.approval_id;
 check(approvalId, `promotion response lacks approval id: ${JSON.stringify(prop.body)}`);
 const attempt = await jreq("POST", base, `/v1/approvals/${approvalId}/approve`,
  { key: cfg.agent_key, body: { reason: "agent attempt" } });
 check(attempt.status === 403, `agent key approve -> ${attempt.status}, expected 403`);
 const tokRw = await oauthFull("read write");
 const attempt2 = await jreq("POST", base, `/v1/approvals/${approvalId}/approve`,
  { bearer: tokRw.access_token, body: { reason: "oauth without promote" } });
 check(attempt2.status === 403,
    `OAuth token without promote approving -> ${attempt2.status}, expected 403`);
 const tokP = await oauthFull("read write promote");
 const decided = await jreq("POST", base, `/v1/approvals/${approvalId}/approve`,
  { bearer: tokP.access_token, body: { reason: "oauth human review" } });
 check(decided.status === 200,
    `OAuth promote approve -> ${decided.status}: ${JSON.stringify(decided.body)}`);
 if (decided.body.status != null) {
  check(decided.body.status === "approved",
     `approval status not approved: ${JSON.stringify(decided.body)}`);
 }
 const approved = await jreq("GET", base, "/v1/approvals",
  { key: cfg.human_key, params: { status: "approved" } });
 check((approved.body.approvals ?? []).some((a) => a.id === approvalId),
    "OAuth-approved promotion not listed as approved");
});

await scenario("C22", "session issuance: create, write, end; disabled agent refused", async () => {
 const base = cfg.base_url, human = cfg.human_key;
 const aid = uid("c22-agent");
 await createAgent(base, human, aid);
 const { apiKey: key } = await mustIssue(base, human, aid, ["read", "write"]);
 const sess = await jreq("POST", base, "/v1/sessions",
  { key, body: { project_id: cfg.project } });
 check([200, 201].includes(sess.status),
    `create session -> ${sess.status}: ${JSON.stringify(sess.body)}`);
 const sid = sess.body.session_id ?? sess.body.id;
 check(sid, `session response lacks session_id: ${JSON.stringify(sess.body)}`);
 const tid = await mustWrite(base, key, aid, cfg.project, "C22 session event", sid);
 const rec = await jreq("GET", base, `/v1/events/${tid}`, { key });
 check(rec.status === 200, `recall session event -> ${rec.status}`);
 check(rec.body.frontmatter?.session_id === sid,
    "event frontmatter session_id does not match issued session");
 const end = await jreq("POST", base, `/v1/sessions/${sid}/end`, { key, body: {} });
 check([200, 204].includes(end.status),
    `end session -> ${end.status}: ${JSON.stringify(end.body)}`);
 if (end.body.status != null) {
  check(end.body.status === "ended", `session status not ended: ${JSON.stringify(end.body)}`);
 }
 const ro = await jreq("POST", base, "/v1/sessions",
  { key: cfg.readonly_key, body: { project_id: cfg.project } });
 check(ro.status === 403, `read-only session create -> ${ro.status}, expected 403`);
 if (cfg.spawn_mode) {
  const aidS = uid("c22-scoped");
  await createAgent(base, human, aidS);
  const { apiKey: ks } = await mustIssue(base, human, aidS, ["read", "write"], [cfg.project]);
  const badSess = await jreq("POST", base, "/v1/sessions",
   { key: ks, body: { project_id: cfg.project_b } });
  check(badSess.status === 403,
     `session for out-of-scope project -> ${badSess.status}, expected 403`);
 }
 const aidD = uid("c22-disabled");
 await createAgent(base, human, aidD);
 const { apiKey: kd } = await mustIssue(base, human, aidD, ["read", "write"]);
 const okSess = await jreq("POST", base, "/v1/sessions",
  { key: kd, body: { project_id: cfg.project } });
 check([200, 201].includes(okSess.status), `pre-disable session -> ${okSess.status}`);
 const patch = await jreq("PATCH", base, `/v1/agents/${aidD}`,
  { key: human, body: { status: "disabled" } });
 check([200, 204].includes(patch.status),
    `disable agent -> ${patch.status}: ${JSON.stringify(patch.body)}`);
 const after = await jreq("POST", base, "/v1/sessions",
  { key: kd, body: { project_id: cfg.project } });
 check([401, 403].includes(after.status),
    `disabled agent session -> ${after.status}, expected 401/403`);
 const read = await getState(base, cfg.project, kd);
 check([401, 403].includes(read.status),
    `disabled agent read -> ${read.status}, expected 401/403`);
});

// -- continuity scenarios (C23-C25), mirroring run_conformance.py ---

function fullHandover(overrides = {}) {
 return {
  completed: [], inProgress: [], decisions: [], blockers: [],
  outstanding: [], nextAgentInstructions: "Continue the conformance work.",
  ...overrides,
 };
}

await scenario("C23", "structured handover: 422 field lists, idempotent repeat, chain continues", async () => {
 const sess = await agent.createSession(cfg.project);
 const sid = sess.session_id;
 check(sid, `session response lacks session_id: ${JSON.stringify(sess)}`);
 const ack = await agent.remember({ projectId: cfg.project,
  type: "timeline_event", sections: SECTIONS, title: "C23 work",
  sessionId: sid });
 let validation = null;
 try {
  await agent.createStructuredHandover(sid, { completed: [ack.tymeline_id] });
 } catch (err) { validation = err; }
 check(validation instanceof TymelineHandoverValidationError,
    `incomplete handover did not raise the typed error: ${validation}`);
 // The SDK fills omitted lists with [] by design, so the field the
 // server must name is the one with no default.
 check(validation.missingFields.includes("next_agent_instructions"),
    `422 missing_fields lacks next_agent_instructions: ${validation.missingFields}`);
 let unknown = null;
 try {
  await agent.createStructuredHandover(sid,
   fullHandover({ completed: ["TYM-UNKNOWN-C23"] }));
 } catch (err) { unknown = err; }
 check(unknown instanceof TymelineHandoverValidationError
    && unknown.unknownIds.includes("TYM-UNKNOWN-C23"),
    `unknown-id handover error wrong: ${unknown}`);
 const body = fullHandover({ completed: [ack.tymeline_id],
  outstanding: [`C23 follow-up ${TOKEN}`] });
 const first = await agent.createStructuredHandover(sid, body);
 check(first.handover_id, `handover lacks handover_id: ${JSON.stringify(first)}`);
 check(first.partial === false, "agent handover marked partial");
 const repeat = await agent.createStructuredHandover(sid, body);
 check(repeat.duplicate === true, "repeat handover not marked duplicate");
 check(repeat.handover_id === first.handover_id,
    "repeat handover created a second record");
 const got = await agent.getSessionHandover(sid);
 check(got.handover_id === first.handover_id,
    `session handover read-back wrong: ${JSON.stringify(got)}`);
 const sess2 = await agent.createSession(cfg.project);
 const ack2 = await agent.remember({ projectId: cfg.project,
  type: "timeline_event", sections: SECTIONS,
  title: "C23 second session work", sessionId: sess2.session_id });
 const second = await agent.createStructuredHandover(sess2.session_id,
  fullHandover({ completed: [ack2.tymeline_id] }));
 check(JSON.stringify(second.continues) === JSON.stringify([first.handover_id]),
    `second handover does not continue the first: ${JSON.stringify(second)}`);
});

await scenario("C24", "orphan partial handover: sweep closes stale session, briefing flags partial, late write corrects", async () => {
 if (!cfg.spawn_mode || !cfg.vault_path) {
  skipScenario("needs spawn mode (vault threshold control)");
 }
 const marker = `C24-ORPHAN-${TOKEN}`;
 const cfgPath = join(cfg.vault_path, "tymeline.yaml");
 const original = readFileSync(cfgPath);
 const text = original.toString("utf8");
 const modified = /^session_orphan_threshold_seconds:\s*\S+/m.test(text)
  ? text.replace(/^session_orphan_threshold_seconds:\s*\S+/m,
          "session_orphan_threshold_seconds: 0")
  : `${text.replace(/\n$/, "")}\nsession_orphan_threshold_seconds: 0\n`;
 writeFileSync(cfgPath, modified);
 try {
  const sess = await agent.createSession(cfg.project);
  const sid = sess.session_id;
  const task = await agent.remember({ projectId: cfg.project, type: "task",
   status: "started", title: "C24 orphan task", sessionId: sid,
   sections: { ...SECTIONS, "Outstanding actions": marker } });
  const done = await agent.remember({ projectId: cfg.project,
   type: "timeline_event", sections: SECTIONS,
   title: "C24 completed step", sessionId: sid });
  const human = client(cfg.human_key, cfg.human_id, { spoolPath: false });
  const swept = await human.sweepSessions(cfg.project);
  check((swept.closed_partial ?? []).includes(sid),
     `sweep did not close the orphan: ${JSON.stringify(swept)}`);
  const closed = await agent.listSessions(cfg.project, "closed-partial");
  check((closed.sessions ?? []).some((s) => s.session_id === sid),
     "closed-partial listing lacks the orphan");
  const partial = await agent.getSessionHandover(sid);
  check(partial.partial === true,
     `orphan handover not marked partial: ${JSON.stringify(partial)}`);
  check(partial.derived === true
     && partial.generated_by === "server-orphan-detection",
     `partial handover not labelled derived: ${JSON.stringify(partial)}`);
  check((partial.outstanding ?? []).includes(marker),
     `partial handover lacks inferred outstanding: ${JSON.stringify(partial)}`);
  check((partial.in_progress ?? []).some((e) => e.task_id === task.tymeline_id),
     `partial handover lacks the started task: ${JSON.stringify(partial)}`);
  check((partial.completed ?? []).includes(done.tymeline_id),
     `partial handover lacks completed work: ${JSON.stringify(partial)}`);
  const view = await agent.resume(cfg.project);
  check(view.partialWarning === true,
     "resume does not flag the partial handover");
  check(view.outstanding.includes(marker),
     "resume lacks the inferred outstanding item");
  check(view.orphanedSessions.some((s) => s.session_id === sid),
     "briefing orphaned_sessions lacks the orphan");
  const late = await agent.remember({ projectId: cfg.project,
   type: "timeline_event", sections: SECTIONS, title: "C24 late write",
   sessionId: sid });
  check(Boolean(late.correction_id),
     `late write ack lacks correction_id: ${JSON.stringify(late)}`);
  const full = await agent.createStructuredHandover(sid, fullHandover({
   completed: [done.tymeline_id, late.tymeline_id],
   inProgress: [{ taskId: task.tymeline_id, status: "started" }],
   outstanding: [marker],
   nextAgentInstructions: `Finish ${marker}.`,
  }));
  check(full.partial === false, "superseding handover marked partial");
  check(JSON.stringify(full.supersedes) === JSON.stringify([partial.handover_id]),
     `superseding handover does not supersede the partial: ${JSON.stringify(full)}`);
 } finally {
  writeFileSync(cfgPath, original);
 }
 const verify = await agent.verify();
 check(verify.ok === true,
    `verify not ok after threshold restore: ${JSON.stringify(verify)}`);
});

await scenario("C25", "continuity briefing: A→B outstanding transfer via briefing + resume, chain links back", async () => {
 const marker = `C25-TRANSFER-${TOKEN}`;
 const instructions = `C25: finish ${marker} and report back.`;
 const sessA = await agent.createSession(cfg.project);
 const task = await agent.remember({ projectId: cfg.project, type: "task",
  status: "started", title: "C25 transfer task",
  sessionId: sessA.session_id,
  sections: { ...SECTIONS, "Outstanding actions": marker } });
 const handA = await agent.createStructuredHandover(sessA.session_id,
  fullHandover({
   inProgress: [{ taskId: task.tymeline_id, status: "started" }],
   outstanding: [marker], nextAgentInstructions: instructions,
  }));
 const view = await agentB.resume(cfg.project);
 check(view.latestHandover?.handover_id === handA.handover_id,
    `B resume latest handover is not A's: ${JSON.stringify(view.latestHandover)}`);
 check(view.outstanding.includes(marker),
    `B resume lacks A's outstanding item: ${JSON.stringify(view.outstanding)}`);
 check(view.nextAgentInstructions === instructions,
    `B resume lacks A's instructions: ${view.nextAgentInstructions}`);
 check(view.partialWarning === false,
    "B resume flags a clean handover as partial");
 const latest = view.briefing?.continuity?.latest_handover;
 check(latest?.id === handA.handover_id
    && (latest.outstanding ?? []).includes(marker),
    `B briefing continuity lacks A's handover: ${JSON.stringify(latest)}`);
 const sessionB = agentB.resumeSession(cfg.project, { heartbeatIntervalMs: 0 });
 await sessionB.start();
 check(sessionB.inheritedOutstanding.includes(marker),
    "B session did not inherit A's outstanding work");
 const done = await sessionB.actionCompleted("C25 transfer completed",
  SECTIONS, { outstanding: `${marker} done; ship the notes` });
 sessionB.noteCompleted(task.tymeline_id);
 sessionB.setNextAgentInstructions("Ship the C25 notes.");
 const endB = await sessionB.end();
 check(endB.handover?.handover_id,
    `B session produced no handover: ${JSON.stringify(endB)}`);
 check(JSON.stringify(endB.handover.continues) === JSON.stringify([handA.handover_id]),
    `B handover does not continue A's: ${JSON.stringify(endB.handover)}`);
 const viewA = await agent.resume(cfg.project);
 check(viewA.latestHandover?.handover_id === endB.handover.handover_id,
    "A's next resume does not see B's handover as latest");
 check((viewA.latestHandover?.completed ?? []).includes(task.tymeline_id),
    "latest handover does not record the transferred task complete");
 check((viewA.latestHandover?.completed ?? []).includes(done.tymeline_id),
    "latest handover does not record B's completion");
});

// -- context/briefing scenarios (mirror context_scenarios.py) -------

await scenario("C26", "context: budget + provenance + debug parity", async () => {
 const term = `ctxprobe${randomUUID().slice(0, 8)}`;
 for (let i = 0; i < 4; i += 1) {
  await agent.remember({ projectId: cfg.project, type: "timeline_event",
   title: `C26 context record ${i}`,
   sections: { ...SECTIONS, Action: `The ${term} decision ${i} stands.`,
    Execution: Array(15 * (i + 1)).fill("detail").join(" ") } });
 }
 const plain = await agent.context({ query: term, projectId: cfg.project,
  tokenBudget: 300 });
 check(plain.tokens_used <= 300,
    `tokens_used ${plain.tokens_used} exceeds budget 300`);
 check(plain.blocks.length > 0, "context returned no blocks for a known term");
 check(!("debug" in plain) && !("weights" in plain),
    "debug payload returned with debug off ");
 // Hybrid ranking may surface a vector-similar block without the
 // literal term; the exact invariant is byte-identical stored body.
 check(plain.blocks[0].content.includes(term),
    "top-ranked block does not contain the query term");
 for (const block of plain.blocks) {
  for (const field of ["tymeline_id", "path", "timestamp", "content",
             "tokens", "score", "why_selected", "provenance"]) {
   check(block[field], `block lacks ${field}: ${JSON.stringify(block)}`);
  }
  const recalled = await agent.recall(block.tymeline_id);
  check(block.content.startsWith("# "),
     "block content lacks the record title line");
  for (const sectionText of Object.values(recalled.sections)) {
   check(block.content.includes(sectionText),
      "block content is not the stored record body");
  }
  check(block.provenance.sha256 && block.provenance.line_start,
     `provenance incomplete: ${JSON.stringify(block.provenance)}`);
 }
 check(plain.blocks.reduce((sum, b) => sum + b.tokens, 0) === plain.tokens_used,
    "block tokens do not sum to tokens_used");
 const debugged = await agent.context({ query: term, projectId: cfg.project,
  tokenBudget: 300, debug: true });
 check(debugged.weights, "debug response lacks weights");
 // Same blocks, same order; scores within recency drift between
 // the two calls (exact float equality is not the Q2 invariant).
 check(debugged.blocks.length === plain.blocks.length
    && debugged.blocks.every((b, i) =>
     b.tymeline_id === plain.blocks[i].tymeline_id
     && Math.abs(b.score - plain.blocks[i].score) <= 1e-4),
    `debug flag changed ranking (Q2 disclosure-only violated): plain=${JSON.stringify(plain.blocks.map((b) => [b.tymeline_id, b.score]))} debug=${JSON.stringify(debugged.blocks.map((b) => [b.tymeline_id, b.score]))}`);
 const candidates = debugged.debug?.candidates ?? [];
 check(candidates.length > 0, "debug response lacks candidates");
 const included = new Set(debugged.blocks.map((b) => b.tymeline_id));
 for (const cand of candidates) {
  if (included.has(cand.tymeline_id)) {
   check(cand.included === true && cand.exclusion_reason === null,
      `included candidate mislabelled: ${JSON.stringify(cand)}`);
  } else {
   check(cand.included === false
      && ["filtered", "superseded", "over_budget", "below_threshold"]
       .includes(cand.exclusion_reason),
      `excluded candidate lacks a reason: ${JSON.stringify(cand)}`);
  }
 }
 const tiny = await agent.context({ query: term, projectId: cfg.project,
  tokenBudget: 1 });
 check(tiny.blocks.length === 0 && tiny.tokens_used === 0,
    `tiny budget packed blocks: ${JSON.stringify(tiny.blocks)}`);
});

await scenario("C27", "briefing: sections + evidenced outstanding completion", async () => {
 const text = `finish exporter C27-ts-${TOKEN}-${randomUUID().slice(0, 6)}`;
 const task = await agent.remember({ projectId: cfg.project, type: "task",
  status: "started", title: "C27 exporter task",
  sections: { ...SECTIONS, Action: "Build the exporter.",
   "Outstanding actions": text } });
 const sess = await agent.createSession(cfg.project);
 await agent.createStructuredHandover(sess.session_id, fullHandover({
  inProgress: [{ taskId: task.tymeline_id, status: "started" }],
  outstanding: [text], nextAgentInstructions: "Finish the exporter.",
 }));
 const before = await agentB.briefing(cfg.project);
 for (const field of ["completed_work", "failures_and_blockers",
            "binding_decisions", "outstanding_dependencies",
            "closed_outstanding", "generated_at",
            "manifest_sha256"]) {
  check(field in before, `briefing missing section ${field}`);
 }
 check(before.outstanding_actions.some((o) => o.text === text),
    "briefing lacks the handed-over outstanding action");
 check(before.outstanding_dependencies.some((d) => d.task_id === task.tymeline_id),
    "briefing dependencies lack the open task");
 const done = await agentB.remember({ projectId: cfg.project,
  type: "timeline_event", title: "C27 exporter finished",
  relationships: { references: [task.tymeline_id] },
  sections: { ...SECTIONS, Action: "Finished the exporter.",
   Outcome: "Exporter shipped." } });
 const after = await agentB.briefing(cfg.project);
 check(!after.outstanding_actions.some((o) => o.text === text),
    "completed outstanding action still listed as open");
 const closed = after.closed_outstanding.find((c) => c.text === text);
 check(closed, "closed_outstanding lacks the completed item");
 check(closed.evidenced_by === done.tymeline_id,
    `closed item evidenced_by is not B's record: ${JSON.stringify(closed)}`);
});

await scenario("C28", "context: filters honoured + budget accounting", async () => {
 const term = `ctxfilter${randomUUID().slice(0, 8)}`;
 const decision = await agent.remember({ projectId: cfg.project,
  type: "decision", title: "C28 filter decision", tags: ["c28-alpha"],
  sections: { ...SECTIONS, Action: `The ${term} ruling stands.` } });
 const task = await agent.remember({ projectId: cfg.project, type: "task",
  status: "started", title: "C28 filter task", tags: ["c28-beta"],
  sections: { ...SECTIONS, Action: `The ${term} task proceeds.` } });
 const base = { query: term, projectId: cfg.project, tokenBudget: 100000 };
 // Filters honoured: every packed block passes the filter, the
 // matching record is packed, filtered-out records carry the
 // "filtered" reason. Exact singletons held only under the
 // hashing test double; a real model may rank other
 // filter-passing records.
 const byType = await agent.context({ ...base, debug: true,
  filters: { types: ["decision"] } });
 const typeIds = byType.blocks.map((b) => b.tymeline_id);
 check(byType.blocks.every((b) => b.type === "decision"),
    `type filter not honoured: ${JSON.stringify(byType.blocks)}`);
 check(typeIds.includes(decision.tymeline_id)
    && !typeIds.includes(task.tymeline_id),
    `type filter packed wrong records: ${JSON.stringify(typeIds)}`);
 let cand = Object.fromEntries(
  byType.debug.candidates.map((c) => [c.tymeline_id, c]));
 check(cand[task.tymeline_id]?.exclusion_reason === "filtered",
    `filtered task lacks filtered reason: ${JSON.stringify(cand[task.tymeline_id])}`);
 const byStatus = await agent.context({ ...base, debug: true,
  filters: { status: ["started"] } });
 const statusIds = byStatus.blocks.map((b) => b.tymeline_id);
 check(byStatus.blocks.every((b) => b.status === "started"),
    `status filter not honoured: ${JSON.stringify(byStatus.blocks)}`);
 check(statusIds.includes(task.tymeline_id)
    && !statusIds.includes(decision.tymeline_id),
    `status filter packed wrong records: ${JSON.stringify(statusIds)}`);
 cand = Object.fromEntries(
  byStatus.debug.candidates.map((c) => [c.tymeline_id, c]));
 check(cand[decision.tymeline_id]?.exclusion_reason === "filtered",
    `filtered decision lacks filtered reason: ${JSON.stringify(cand[decision.tymeline_id])}`);
 const byTag = await agent.context({ ...base, debug: true,
  filters: { tags: ["c28-alpha"] } });
 const tagIds = byTag.blocks.map((b) => b.tymeline_id);
 check(tagIds.includes(decision.tymeline_id)
    && !tagIds.includes(task.tymeline_id),
    `tag filter packed wrong records: ${JSON.stringify(tagIds)}`);
 cand = Object.fromEntries(
  byTag.debug.candidates.map((c) => [c.tymeline_id, c]));
 check(cand[task.tymeline_id]?.exclusion_reason === "filtered",
    `tag-filtered task lacks filtered reason: ${JSON.stringify(cand[task.tymeline_id])}`);
 const full = await agent.context({ ...base, debug: true });
 check(full.budget.used === full.tokens_used,
    "budget.used disagrees with tokens_used");
 check(full.blocks.reduce((sum, b) => sum + b.tokens, 0) === full.tokens_used,
    "block tokens do not sum to tokens_used");
 const excludedTotal = Object.values(full.excluded_summary)
  .reduce((sum, n) => sum + n, 0);
 check(excludedTotal + full.blocks.length === full.debug.candidates.length,
    "exclusion accounting does not cover every candidate");
 check(full.budget.blocks_excluded === excludedTotal,
    "budget.blocks_excluded disagrees with excluded_summary");
});

// -- graph scenarios (mirror graph_scenarios.py) ----------------------

const ROT = {
 Action: "Rotated the session signing key and verified health checks passed across all payment services.",
 Reason: "Scheduled rotation of signing keys reduces blast radius if a key leaks.",
 Execution: "Generated a new signing key, deployed it to the payments api, restarted workers, and confirmed token verification succeeded.",
 Outcome: "Key rotation completed; health checks passed; no failed token verifications observed.",
 Decisions: "Keep the ninety day rotation cadence for signing keys.",
 "Outstanding actions": "None",
 "Next agent instructions": "Repeat rotation on schedule.",
};

function gsections(action, reason, execution, outcome) {
 return { Action: action, Reason: reason, Execution: execution,
  Outcome: outcome, Decisions: "None", "Outstanding actions": "None",
  "Next agent instructions": "None" };
}

async function gwrite(title, sections, opts = {}) {
 const r = await jreq("POST", cfg.base_url, "/v1/events", {
  key: cfg.agent_key,
  body: { project_id: cfg.project, agent_id: cfg.agent_id, title,
   sections, type: opts.type ?? "timeline_event",
   status: opts.status ?? "completed", sensitivity: "normal",
   relationships: opts.relationships ?? {}, tags: opts.tags ?? [],
   timestamp: opts.timestamp ?? null },
 });
 check([200, 201].includes(r.status),
    `write '${title}' -> ${r.status}: ${JSON.stringify(r.body)}`);
 return r.body.tymeline_id;
}

function edgeBetween(body, a, b, type) {
 return (body.edges ?? []).find((e) =>
  new Set([e.source_id, e.target_id]).size === 2
  && [a, b].includes(e.source_id) && [a, b].includes(e.target_id)
  && (type === undefined || e.type === type)) ?? null;
}

async function seedWorkedExample(token) {
 const ids = {};
 ids.D0 = await gwrite(`Use static signing keys ${token}`,
  gsections("Adopt one long-lived static credential shared by every service.",
   "Simplicity of a single shared secret.",
   "Provisioned the static credential in the configuration vault.",
   "Static credential in force."),
  { type: "decision", timestamp: "2026-11-01T09:00:00Z" });
 ids.D1 = await gwrite(`Use rotating signing keys ${token}`,
  gsections("Policy: rotate credentials every ninety days with overlap windows.",
   "Bounded lifetime limits exposure after leaks.",
   "Drafted the rotation policy and overlap procedure document.",
   "Policy approved by the security review board."),
  { type: "decision", timestamp: "2026-11-05T09:00:00Z",
   relationships: { supersedes: [ids.D0] } });
 ids.FAKE = `TYM-${randomUUID().replaceAll("-", "").slice(0, 26).toUpperCase()}`;
 ids.T1 = await gwrite(`Rotate session signing key ${token}`,
  gsections("Task checklist: schedule downtime window, notify merchants, prepare rollback plan.",
   "Implements the rotation policy decision.",
   "Booked the maintenance window and drafted merchant notifications.",
   "Task started; awaiting the dependency."),
  { type: "task", status: "started", timestamp: "2026-11-06T09:00:00Z",
   relationships: { implements: [ids.D1], depends_on: [ids.FAKE] } });
 ids.EOLD = await gwrite(`Key rotated ${token}`, { ...ROT },
  { timestamp: "2026-11-10T09:00:00Z" });
 ids.E1 = await gwrite(`Key rotated ${token}`,
  { ...ROT, Execution: `${ROT.Execution} Runbook: [[secrets-rotation-${token}]]` },
  { timestamp: "2026-12-01T09:00:00Z",
   relationships: { references: [ids.T1] } });
 ids.ISO = await gwrite(`Database backup verified ${token}`,
  gsections("Restored the nightly database backup into an isolated sandbox cluster.",
   "Quarterly restore drills prove backups work.",
   "Replayed write-ahead logs and ran checksum comparisons on restored tables.",
   "Restore drill passed with zero mismatches."),
  { timestamp: "2026-11-15T09:00:00Z" });
 return ids;
}

await scenario("C29", "graph neighbours/path/provenance on the worked example", async () => {
 const token = `g29ts${randomUUID().slice(0, 8)}`;
 const ids = await seedWorkedExample(token);
 // EOLD is reachable only via the inferred similar_to (embedding) edge,
 // so those assertions need a real embedding provider — mirroring
 // graph_scenarios.py. Without one they cannot hold.
 const health = await jreq("GET", cfg.base_url, "/v1/health", {});
 const emb = health.body.embeddings ?? {};
 const activeModel = emb.active_model ?? "";
 const realEmbeddings = health.status === 200 && Boolean(emb.enabled)
  && !emb.degraded && Boolean(activeModel)
  && !activeModel.startsWith("tymeline-hash-embed");
 const nb = await agent.graphNeighbours(ids.E1);
 const nodeIds = new Set(nb.nodes.map((n) => n.node_id));
 check(nodeIds.has(ids.T1), "neighbours(E1) lacks T1");
 if (realEmbeddings) {
  check(nodeIds.has(ids.EOLD), "neighbours(E1) lacks older rotation event");
 }
 const refId = `ref:secrets-rotation-${token}`;
 check(nodeIds.has(refId), "neighbours(E1) lacks wikilink reference node");
 const refEdge = edgeBetween(nb, ids.E1, ids.T1, "references");
 check(refEdge, "missing E1 references T1 edge");
 check(refEdge.explicit === true, "references edge not explicit");
 check((refEdge.source_path ?? "").endsWith(".md"),
    "references edge lacks source_path provenance");
 check(Number.isInteger(refEdge.source_line) && refEdge.source_line >= 1,
    "references edge lacks source_line provenance");
 check(refEdge.source_field === "relationships.references",
    "references edge source_field wrong");
 const link = edgeBetween(nb, ids.E1, refId, "links_to");
 check(link && link.source_line >= 1,
    "links_to edge missing or lacks line provenance");
 if (realEmbeddings) {
  const sim = edgeBetween(nb, ids.E1, ids.EOLD, "similar_to");
  check(sim, "similar_to inferred edge not surfaced");
  check(sim.explicit === false && sim.confidence >= 0.75,
     `similar_to edge wrong: ${JSON.stringify(sim)}`);
 }
 const t1nb = await agent.graphNeighbours(ids.T1);
 const stub = t1nb.nodes.find((n) => n.node_id === ids.FAKE);
 check(stub && stub.missing === true,
    "missing depends_on target has no stub node");
 const dep = edgeBetween(t1nb, ids.T1, ids.FAKE, "depends_on");
 check(dep && dep.explicit === true, "depends_on edge to stub missing");
 const path = await agent.graphPath(ids.D0, ids.E1,
  { edgeTypes: ["supersedes", "implements", "references"] });
 check(path.found === true && path.length === 3,
    `explicit path wrong: ${JSON.stringify(path)}`);
 const noPath = await agent.graphPath(ids.D0, ids.ISO);
 check(noPath.found === false,
    "path to isolated record must be an explicit no-path result");
});

await scenario("C30", "graph query stability + lazy sync", async () => {
 const token = `g30ts${randomUUID().slice(0, 8)}`;
 const ids = await seedWorkedExample(token);
 const first = await agent.graphImportance({ projectId: cfg.project });
 const second = await agent.graphImportance({ projectId: cfg.project });
 check(JSON.stringify(first.results) === JSON.stringify(second.results),
    "importance results differ across repeated calls");
 check(first.manifest_sha256 === second.manifest_sha256,
    "importance manifest hash unstable");
 const nb1 = await agent.graphNeighbours(ids.E1, { depth: 2 });
 const nb2 = await agent.graphNeighbours(ids.E1, { depth: 2 });
 check(JSON.stringify(nb1) === JSON.stringify(nb2),
    "neighbours differ across repeated calls");
 check(nb1.edges.every((e) => e.source_path),
    "an edge lacks source_path provenance");
 const e2 = await gwrite(`Follow-up verification ${token}`,
  gsections("Re-ran token verification after the rotation window closed.",
   "Confirm no straggler services reject new tokens.",
   "Probed every service endpoint with fresh tokens.",
   "All endpoints accept the rotated key."),
  { timestamp: "2026-12-02T09:00:00Z",
   relationships: { references: [ids.E1] } });
 const nb3 = await agent.graphNeighbours(ids.E1);
 check(nb3.nodes.some((n) => n.node_id === e2),
    "new record missing after lazy sync");
 check(nb3.manifest_sha256 !== nb1.manifest_sha256,
    "manifest hash did not move after a write");
 const sub = await agent.graphSubgraph({ projectId: cfg.project, limit: 2 });
 check(sub.form === "supernodes",
    "subgraph over the node cap must use supernode form");
});

await scenario("C31", "inferred-edge promotion gate: 0.75 surfacing, no auto-promote, human approval writes Markdown", async () => {
 const token = `g31ts${randomUUID().slice(0, 8)}`;
 const shared4 = [`g31-${token}-a`, `g31-${token}-b`, `g31-${token}-c`, `g31-${token}-d`];
 const a = await gwrite(`Cache warmup ${token}`,
  gsections("Warmed the product catalogue cache after the morning deploy.",
   "Cold caches caused slow first requests.",
   "Preloaded hot catalogue entries into redis memory shards.",
   "Warmup finished; latency normalised."),
  { timestamp: "2026-11-20T09:00:00Z", tags: shared4 });
 const b = await gwrite(`CDN purge ${token}`,
  gsections("Purged stale marketing banners from the content delivery network edges.",
   "Campaign pages showed outdated pricing.",
   "Issued purge requests for banner assets in every region.",
   "Banners refreshed worldwide."),
  { timestamp: "2026-11-21T09:00:00Z", tags: shared4 });
 const shared2 = [`g31-${token}-x`, `g31-${token}-y`];
 const c = await gwrite(`Audit export ${token}`,
  gsections("Exported the quarterly audit trail to the compliance archive bucket.",
   "Auditors requested machine-readable exports.",
   "Generated signed export bundles with checksums.",
   "Export delivered to auditors."),
  { timestamp: "2026-11-22T09:00:00Z", tags: shared2 });
 const d = await gwrite(`Invoice reconciliation ${token}`,
  gsections("Reconciled supplier invoices against purchase orders for October.",
   "Finance flagged unmatched invoice totals.",
   "Matched invoice lines to receipts and flagged two discrepancies.",
   "Reconciliation complete; discrepancies logged."),
  { timestamp: "2026-11-23T09:00:00Z", tags: shared2 });

 const nbA = await agent.graphNeighbours(a);
 const edge = edgeBetween(nbA, a, b, "related_to");
 check(edge, "related_to (0.8) edge not surfaced");
 check(edge.explicit === false && edge.confidence >= 0.75,
    `related_to edge wrong: ${JSON.stringify(edge)}`);
 const nbC = await agent.graphNeighbours(c);
 check(!edgeBetween(nbC, c, d, "related_to"),
    "below-threshold (0.6) edge surfaced by default");
 // The below-threshold flag is admin-only (hardening):
 // agents are refused; the human admin may probe with it.
 let agentRefused = false;
 try {
  await agent.graphNeighbours(c, { includeBelowThreshold: true });
 } catch (err) {
  agentRefused = err?.status === 403 || /403|promote scope/.test(String(err?.message ?? err));
 }
 check(agentRefused, "agent below-threshold probe was not refused with 403");
 const humanClient = client(cfg.human_key, cfg.human_id, { spoolPath: false });
 const nbCFlag = await humanClient.graphNeighbours(c, { includeBelowThreshold: true });
 const low = edgeBetween(nbCFlag, c, d, "related_to");
 check(low && low.confidence < 0.75,
    "below-threshold edge missing under the admin flag");

 async function recall(tid) {
  const r = await jreq("GET", cfg.base_url, `/v1/events/${tid}`,
   { key: cfg.agent_key });
  check(r.status === 200, `recall -> ${r.status}`);
  return r.body;
 }
 const source = edge.source_id;
 const target = edge.target_id;
 const refsOf = async (tid) =>
  (await recall(tid)).frontmatter?.relationships?.references ?? [];
 check(!(await refsOf(source)).includes(target),
    "inferred edge auto-promoted into Markdown");
 let r = await jreq("POST", cfg.base_url,
  `/v1/graph/edges/inferred/${low.edge_id}/propose`,
  { key: cfg.agent_key, body: { reason: "conformance" } });
 check(r.status === 422,
    `below-threshold propose -> ${r.status}, expected 422`);
 r = await jreq("POST", cfg.base_url,
  `/v1/graph/edges/inferred/${edge.edge_id}/propose`,
  { key: cfg.readonly_key, body: { reason: "conformance" } });
 check(r.status === 403, `read-only propose -> ${r.status}, expected 403`);
 const approval = await agent.proposeGraphEdge(edge.edge_id, "conformance c31");
 const approvalId = approval.id ?? approval.approval_id;
 check(approvalId, `proposal lacks approval id: ${JSON.stringify(approval)}`);
 check(!(await refsOf(source)).includes(target),
    "proposal alone changed Markdown");
 r = await jreq("POST", cfg.base_url,
  `/v1/graph/approvals/${approvalId}/approve`,
  { key: cfg.agent_key, body: { reason: "agent attempt" } });
 check(r.status === 403, `agent approve -> ${r.status}, expected 403`);
 r = await jreq("POST", cfg.base_url,
  `/v1/graph/approvals/${approvalId}/approve`,
  { key: cfg.human_key, body: { reason: "reviewed" } });
 check(r.status === 200, `human approve -> ${r.status}: ${JSON.stringify(r.body)}`);
 check(r.body.status === "approved",
    `approval not approved: ${JSON.stringify(r.body)}`);
 check((await refsOf(source)).includes(target),
    "approved relationship missing from frontmatter");
 const nbAfter = await agent.graphNeighbours(source);
 const explicit = edgeBetween(nbAfter, source, target, "references");
 check(explicit && explicit.explicit === true,
    "explicit edge missing after approval");
});

// -- embedding scenarios (mirror embedding_scenarios.py) -------------

await scenario("C32", "embeddings: hybrid search finds a paraphrase keyword search misses (real provider)", async () => {
 const health = await jreq("GET", cfg.base_url, "/v1/health", {});
 check(health.status === 200, `health -> ${health.status}`);
 const status = health.body.embeddings ?? {};
 const active = status.active_model ?? "";
 if (!status.enabled || status.degraded || active.startsWith("tymeline-hash-embed")) {
  skipScenario(`C32 needs a real embedding provider (active_model=${active}, degraded=${status.degraded})`);
 }
 const marker = `c32-ts-${TOKEN}`;
 const target = await agent.remember({ projectId: cfg.project,
  type: "timeline_event", title: `C32 duplicate ledger entries ${marker}`,
  sections: { ...SECTIONS,
   Action: "Gateway notifications arrived again after timeouts, producing duplicate ledger entries for one purchase; the dedup window was widened." } });
 await agent.remember({ projectId: cfg.project, type: "timeline_event",
  title: `C32 unrelated note ${marker}`,
  sections: { ...SECTIONS,
   Action: "The office plants were watered and the meeting room booking calendar was tidied for the week." } });
 const query = "buyers saw repeated debits for a single checkout";
 const keyword = await agent.searchMemory(query, { projectId: cfg.project });
 check(!keyword.results.some((r) => r.tymeline_id === target.tymeline_id),
    "paraphrase target unexpectedly matched keyword search");
 const hybrid = await agent.searchMemory(query,
  { projectId: cfg.project, mode: "hybrid" });
 const hit = hybrid.results.find((r) => r.tymeline_id === target.tymeline_id);
 check(hit, `hybrid search missed the paraphrase target: ${JSON.stringify(hybrid)}`);
 check((hit.score_components?.vector ?? 0) >= 0.5,
    `target vector component too low: ${JSON.stringify(hit.score_components)}`);
 check(hybrid.search?.embedding_model === active,
    "hybrid search does not report the active model");
});

await scenario("C33", "embeddings: hybrid contract, active-model reporting, vector component in debug", async () => {
 const health = await jreq("GET", cfg.base_url, "/v1/health", {});
 const status = health.body.embeddings ?? {};
 for (const field of ["enabled", "provider", "active_model",
            "embedded_records", "missing_records", "degraded"]) {
  check(field in status, `health embeddings lacks ${field}`);
 }
 const term = `hybprobe${randomUUID().slice(0, 8)}`;
 const rec = await agent.remember({ projectId: cfg.project,
  type: "timeline_event", title: `C33 hybrid record ${term}`,
  sections: { ...SECTIONS, Action: `The ${term} record anchors hybrid search.` } });
 const hybrid = await agent.searchMemory(term,
  { projectId: cfg.project, mode: "hybrid" });
 check(hybrid.search?.mode === "hybrid",
    `search meta mode wrong: ${JSON.stringify(hybrid.search)}`);
 check(hybrid.search?.weights_version, "hybrid search lacks weights_version");
 check(hybrid.search?.embedding_model === status.active_model,
    "hybrid search model disagrees with health");
 check(hybrid.next_cursor === null, "hybrid search must not cursor-paginate");
 const hit = hybrid.results.find((r) => r.tymeline_id === rec.tymeline_id);
 check(hit, `hybrid search missed its record: ${JSON.stringify(hybrid)}`);
 for (const field of ["full_text", "vector", "recency", "importance"]) {
  check(field in (hit.score_components ?? {}),
     `score_components lacks ${field}`);
 }
 let r = await jreq("GET", cfg.base_url, "/v1/search",
  { key: cfg.agent_key, params: { q: term, mode: "semantic" } });
 check(r.status === 422, `invalid mode -> ${r.status}, expected 422`);
 r = await jreq("GET", cfg.base_url, "/v1/search",
  { key: cfg.agent_key, params: { q: term, mode: "hybrid", cursor: "not-a-cursor" } });
 check(r.status === 422, `hybrid+cursor -> ${r.status}, expected 422`);
 const context = await agent.context({ query: term, projectId: cfg.project,
  tokenBudget: 100000, debug: true });
 check(context.embedding?.model === status.active_model,
    "context does not report the active embedding model");
 check((context.debug?.candidates ?? [])
     .some((c) => "vector" in (c.components ?? {})),
    "context debug candidates lack the vector component");
});

// -- webhook scenarios (mirror webhook_scenarios.py) -------------------

function startReceiver(statuses = []) {
 const requests = [];
 const queue = [...statuses];
 const server = createServer((req, res) => {
  const chunks = [];
  req.on("data", (chunk) => chunks.push(chunk));
  req.on("end", () => {
   requests.push({ headers: req.headers, body: Buffer.concat(chunks) });
   res.writeHead(queue.length ? queue.shift() : 200);
   res.end("ok");
  });
 });
 return new Promise((resolve) => {
  server.listen(0, "127.0.0.1", () => {
   resolve({
    requests,
    queue,
    url: `http://127.0.0.1:${server.address().port}/hook`,
    async waitFor(n, timeoutMs = 20000) {
     const deadline = Date.now() + timeoutMs;
     while (Date.now() < deadline) {
      if (requests.length >= n) return true;
      await new Promise((r) => setTimeout(r, 50));
     }
     return requests.length >= n;
    },
    stop: () => server.close(),
   });
  });
 });
}

const humanClient = () =>
 client(cfg.human_key, cfg.human_id, { spoolPath: false });

async function createWebhookSub(receiver, events = ["record.created"]) {
 try {
  return await humanClient().createWebhook(receiver.url, events, {
   projectId: cfg.project, allowPrivate: true,
  });
 } catch (err) {
  if (/hosted/.test(String(err?.message ?? err))) {
   skipScenario("hosted server refuses allow_private; webhook delivery scenarios need a local-development server");
  }
  throw err;
 }
}

async function writeRecord(title, marker) {
 const result = await agent.remember({
  projectId: cfg.project, type: "timeline_event", title,
  sections: { ...SECTIONS, Action: `Webhook probe ${marker}.` },
 });
 check(result.tymeline_id, `write lacks tymeline_id: ${JSON.stringify(result)}`);
 return result.tymeline_id;
}

await scenario("C34", "webhooks: signed delivery, HMAC verify, minimal payload, delete stops delivery", async () => {
 const receiver = await startReceiver([200]);
 let sub = null;
 try {
  sub = await createWebhookSub(receiver);
  check(sub.secret?.startsWith("whsec_"), `create lacks whsec_ secret: ${JSON.stringify(sub)}`);
  const marker = `c34ts-${TOKEN}-${randomUUID().slice(0, 6)}`;
  const tid = await writeRecord(`C34 webhook record ${marker}`, marker);
  if (!(await receiver.waitFor(1))) {
   const page = await humanClient().listWebhookDeliveries(sub.id);
   const first = page.deliveries[0];
   if (first?.attempts?.[0] && first.attempts[0].status_code === null) {
    skipScenario(`server cannot reach the conformance receiver (${first.attempts[0].error})`);
   }
   check(false, `no webhook delivery received; log: ${JSON.stringify(page)}`);
  }
  const { headers, body } = receiver.requests[0];
  check(headers["x-tymeline-event"] === "record.created",
   `X-Tymeline-Event: ${headers["x-tymeline-event"]}`);
  check(headers["x-tymeline-delivery"], "X-Tymeline-Delivery header missing");
  check(verifyWebhookSignature(sub.secret, body, headers["x-tymeline-signature"]),
   "SDK signature verification failed");
  const tampered = Buffer.from(body.toString("utf8").replace("record.created", "record.creat3d"));
  check(!verifyWebhookSignature(sub.secret, tampered, headers["x-tymeline-signature"]),
   "tampered body verified");
  const event = parseWebhookEvent(body);
  check(event.type === "record.created" && event.project_id === cfg.project
   && event.data.tymeline_id === tid, `payload mismatch: ${JSON.stringify(event)}`);
  check(!body.includes(marker), "payload leaks record body content");
  const page = await humanClient().listWebhookDeliveries(sub.id);
  check(page.deliveries[0]?.status === "delivered"
   && page.deliveries[0].attempts[0]?.status_code === 200,
   `delivery log wrong: ${JSON.stringify(page)}`);
  await humanClient().deleteWebhook(sub.id);
  sub = null;
  await writeRecord(`C34 post-delete record ${marker}`, marker);
  await new Promise((r) => setTimeout(r, 1500));
  check(receiver.requests.length === 1, "delivery arrived after subscription deletion");
 } finally {
  if (sub) await humanClient().deleteWebhook(sub.id).catch(() => {});
  receiver.stop();
 }
});

await scenario("C35", "webhooks: backoff retries with stable event ids; dead-letter + redelivery", async () => {
 const receiver = await startReceiver([500, 500, 200]);
 let sub = null;
 try {
  sub = await createWebhookSub(receiver);
  const marker = `c35ts-${TOKEN}-${randomUUID().slice(0, 6)}`;
  await writeRecord(`C35 retry record ${marker}`, marker);
  const human = humanClient();
  let first = null;
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline && !first) {
   const page = await human.listWebhookDeliveries(sub.id);
   first = page.deliveries.find((d) => d.attempt_count >= 1) ?? null;
   if (!first) await new Promise((r) => setTimeout(r, 100));
  }
  check(first, "no delivery attempt recorded");
  check(first.attempts[0].status_code === 500 && first.attempts[0].outcome === "retry",
   `first attempt not a retryable failure: ${JSON.stringify(first)}`);
  if (first.status === "pending") {
   check(first.next_attempt_at, "retry not scheduled (no next_attempt_at)");
  }
  if (await receiver.waitFor(3, 25000)) {
   const requests = receiver.requests.slice(0, 3);
   const eventIds = new Set(requests.map(({ body }) => parseWebhookEvent(body).event_id));
   check(eventIds.size === 1, `event_id changed across retries: ${[...eventIds]}`);
   check(requests.every(({ headers, body }) =>
    verifyWebhookSignature(sub.secret, body, headers["x-tymeline-signature"])),
    "retry signature does not verify");
  }
  receiver.queue.push(400);
  await writeRecord(`C35 dead-letter record ${marker}`, marker);
  let dead = null;
  const deadDeadline = Date.now() + 20000;
  while (Date.now() < deadDeadline && !dead) {
   const page = await human.listWebhookDeliveries(sub.id);
   dead = page.deliveries.find(
    (d) => d.status === "dead" && d.event_id !== first.event_id) ?? null;
   if (!dead) await new Promise((r) => setTimeout(r, 100));
  }
  check(dead, "non-retryable delivery did not dead-letter");
  receiver.queue.push(200);
  const before = receiver.requests.length;
  const redelivered = await human.redeliverWebhook(sub.id, dead.delivery_id);
  check(redelivered.event_id === dead.event_id, "redelivery changed the event_id");
  check(await receiver.waitFor(before + 1, 20000), "redelivery did not arrive");
 } finally {
  if (sub) await humanClient().deleteWebhook(sub.id).catch(() => {});
  receiver.stop();
 }
});

await scenario("C36", "webhooks: SSRF guard, human-only creation, per-project visibility, secret shown once", async () => {
 const receiver = await startReceiver([200]);
 let sub = null;
 try {
  let r = await jreq("POST", cfg.base_url, "/v1/webhooks", {
   key: cfg.human_key,
   body: { url: receiver.url, events: ["record.created"],
       project_id: cfg.project, allow_private: false },
  });
  check(r.status === 422, `private URL without allow_private -> ${r.status}, expected 422`);
  r = await jreq("POST", cfg.base_url, "/v1/webhooks", {
   key: cfg.agent_key,
   body: { url: receiver.url, events: ["record.created"],
       project_id: cfg.project, allow_private: true },
  });
  check(r.status === 403, `agent create -> ${r.status}, expected 403`);
  sub = await createWebhookSub(receiver);
  const human = humanClient();
  const got = await human.getWebhook(sub.id);
  check(!("secret" in got), `GET re-exposes the secret: ${JSON.stringify(got)}`);
  const listed = await human.listWebhooks();
  check(!JSON.stringify(listed).includes(sub.secret), "list response contains the secret");
  const rotated = await human.rotateWebhookSecret(sub.id, 0);
  check(rotated.secret && rotated.secret !== sub.secret,
   `rotate did not issue a new secret: ${JSON.stringify(rotated)}`);
  const types = await agent.webhookEventTypes();
  check(types.events.some((e) => e.type === "record.created"),
   `event-types lacks record.created: ${JSON.stringify(types)}`);
 } finally {
  if (sub) await humanClient().deleteWebhook(sub.id).catch(() => {});
  receiver.stop();
 }
});

console.log(JSON.stringify(results));
