#!/usr/bin/env python3
"""Tymeline conformance suite.

Black-box scenarios any Tymeline client implementation can run against a
Tymeline server: authentication and scope enforcement, agent-identity
binding, write/recall round-trip, idempotency, search provenance, the
human-only approval gate, handover continuity, briefing shape, timeline
pagination, verification, the error model, rate limiting, (for SDK
adapters) secret redaction and offline-spool replay, and the identity scenarios: the scope matrix (incl. the local-vs-hosted
promote-propose default), key rotation grace, revocation immediacy,
per-project scopes, the OAuth 2.0 PKCE flow with refresh-token reuse
detection, OAuth-token promotion approval, and session issuance; and
the continuity scenarios: structured-handover completeness and
idempotency, orphan partial handovers with late-write corrections,
and the continuity briefing carrying outstanding work from one agent
to the next.

The suite is public, and passing it confers **no**
"Tymeline-compatible" certification mark — that mark is deferred. A pass is evidence, not certification.

Usage (standalone; primary path is an already-running server):
  python conformance/run_conformance.py --base-url http://127.0.0.1:8765 \
    --agent-key ... --agent-b-key ... --human-key ... --readonly-key ...

Spawn mode (full suite) requires an explicit server checkout:
  python conformance/run_conformance.py --server-checkout /path/to/tymeline-server
Without --base-url or --server-checkout the runner exits with an
explanation rather than guessing a layout.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
# Scenario modules live beside this runner in the standalone layout.
sys.path.insert(0, str(HERE.parent))
# Set only in spawn mode, from --server-checkout.
SERVER_ROOT = None

# Privacy (ADR-006): spawned servers run the local embedding model;
# ONNX Runtime telemetry is disabled and the model loads offline
# from cache. No Microsoft contact is required or made.
os.environ["ORT_DISABLE_TELEMETRY"] = "1"
os.environ.setdefault("HF_HUB_OFFLINE", "1")
# Conformance exercises the production default (Q3: local model), so
# pin the provider explicitly: the in-process vault setup and the
# spawned servers must agree on the active model, and a caller's
# test-double override (e.g. pytest's hashing) must not leak in.
# Without the model, embedding scenarios skip via the degraded flag.
os.environ["TYMELINE_EMBEDDINGS_PROVIDER"] = "local"

import httpx # noqa: E402

SECTIONS = {"Action": "Conformance action.", "Reason": "Conformance.",
      "Execution": "Ran the scenario.", "Outcome": "Recorded.",
      "Decisions": "None", "Outstanding actions": "None",
      "Next agent instructions": "Continue."}

TOKEN = uuid.uuid4().hex[:10]


def free_port():
  with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    return s.getsockname()[1]


class Result:
  def __init__(self, cid, name, status, detail=""):
    self.id, self.name, self.status, self.detail = cid, name, status, detail

  def as_dict(self):
    return {"id": self.id, "name": self.name, "status": self.status,
        "detail": self.detail}


def check(cond, detail):
  if not cond:
    raise AssertionError(detail)


# ---------------------------------------------------------------------------
# Adapters: one facade over raw REST and the Python SDK. The TypeScript
# adapter is a Node script emitting the same result schema.
# ---------------------------------------------------------------------------

class RawAdapter:
  name = "raw"
  sdk_features = False

  def __init__(self, cfg):
    self.cfg = cfg
    self.http = httpx.Client(base_url=cfg["base_url"], timeout=10,
                 trust_env=False)

  def req(self, method, path, key=None, body=None, headers=None, params=None):
    h = {}
    if key:
      h["X-API-Key"] = key
    if headers:
      h.update(headers)
    return self.http.request(method, path, json=body, headers=h, params=params)

  def write(self, title, sections=None, idempotency_key=None, agent_id=None,
       key=None, status="completed", type_="timeline_event",
       sensitivity="normal", session_id=None):
    body = {"project_id": self.cfg["project"],
        "agent_id": agent_id or self.cfg["agent_id"],
        "title": title, "sections": sections or SECTIONS,
        "type": type_, "status": status, "sensitivity": sensitivity,
        "session_id": session_id}
    return self.req("POST", "/v1/events", key=key or self.cfg["agent_key"],
            body=body,
            headers={"Idempotency-Key": idempotency_key or uuid.uuid4().hex})

  def recall(self, tid):
    return self.req("GET", f"/v1/events/{tid}", key=self.cfg["agent_key"])

  def search(self, q):
    return self.req("GET", "/v1/search", key=self.cfg["agent_key"],
            params={"q": q, "project_id": self.cfg["project"]})

  def briefing(self, key=None):
    return self.req("GET", f"/v1/projects/{self.cfg['project']}/briefing",
            key=key or self.cfg["agent_key"])

  def timeline(self, limit=50, cursor=None):
    params = {"limit": limit}
    if cursor:
      params["cursor"] = cursor
    return self.req("GET", f"/v1/projects/{self.cfg['project']}/timeline",
            key=self.cfg["agent_key"], params=params)

  def handover(self, session_id):
    return self.req("POST", f"/v1/projects/{self.cfg['project']}/handover",
            key=self.cfg["agent_key"], body={"session_id": session_id})

  # -- continuity ----------------------------------------------------

  def create_session(self, key=None):
    return self.req("POST", "/v1/sessions", key=key or self.cfg["agent_key"],
            body={"project_id": self.cfg["project"]})

  def structured_handover(self, session_id, body, key=None):
    return self.req("POST", f"/v1/sessions/{session_id}/handover",
            key=key or self.cfg["agent_key"], body=body)

  def session_handover(self, session_id, key=None):
    return self.req("GET", f"/v1/sessions/{session_id}/handover",
            key=key or self.cfg["agent_key"])

  def latest_handover(self, key=None):
    return self.req("GET",
            f"/v1/projects/{self.cfg['project']}/handover/latest",
            key=key or self.cfg["agent_key"])

  def list_sessions(self, state=None, key=None):
    return self.req("GET", f"/v1/projects/{self.cfg['project']}/sessions",
            key=key or self.cfg["agent_key"],
            params={"state": state} if state else None)

  def sweep(self):
    return self.req("POST", "/v1/sessions/sweep", key=self.cfg["human_key"],
            body={"project_id": self.cfg["project"]})

  def resume_view(self, key=None):
    """The continuity resume data, derived from briefing + latest
    handover exactly as an SDK's resume() presents it."""
    brief = self.briefing(key=key).json()
    continuity = brief.get("continuity") or {}
    latest = continuity.get("latest_handover") or {}
    return {
      "briefing": brief,
      "latest_handover_id": latest.get("id"),
      "outstanding": latest.get("outstanding") or [],
      "next_agent_instructions": latest.get("next_agent_instructions") or "",
      "partial_warning": latest.get("partial") is True,
      "orphaned_sessions": continuity.get("orphaned_sessions") or [],
    }


class PythonSdkAdapter:
  name = "python"
  sdk_features = True

  def __init__(self, cfg):
    from tymeline_sdk import TymelineClient
    self.cfg = cfg
    self.TymelineClient = TymelineClient
    self.raw = RawAdapter(cfg) # for auth/error-shape probes SDKs hide
    self.spool_dir = tempfile.mkdtemp(prefix="tymeline-conf-spool-")
    self.client = TymelineClient(
      cfg["agent_key"], cfg["agent_id"], base_url=cfg["base_url"],
      spool_path=str(Path(self.spool_dir) / "spool.jsonl"),
      max_retries=1, backoff_base=0.05)
    self.client.http = httpx.Client(base_url=cfg["base_url"], timeout=10,
                    trust_env=False)

  def write(self, title, sections=None, idempotency_key=None, agent_id=None,
       key=None, status="completed", type_="timeline_event",
       sensitivity="normal", session_id=None):
    client = self.client
    if agent_id or key:
      client = self.TymelineClient(
        key or self.cfg["agent_key"], agent_id or self.cfg["agent_id"],
        base_url=self.cfg["base_url"], spool_path=False,
        max_retries=0, backoff_base=0.01)
      client.http = httpx.Client(base_url=self.cfg["base_url"], timeout=10,
                    trust_env=False)
    try:
      ack = client.remember(self.cfg["project"], type_, sections or SECTIONS,
                 title=title, status=status,
                 sensitivity=sensitivity,
                 session_id=session_id,
                 idempotency_key=idempotency_key)
      return _FakeResponse(200 if ack.get("duplicate") else 201, ack)
    except Exception as exc: # typed SDK errors carry status/code
      return _FakeResponse(getattr(exc, "status", 0) or 0,
                 {"code": getattr(exc, "code", None),
                 "message": getattr(exc, "message", str(exc)),
                 "request_id": getattr(exc, "request_id", None)})

  def recall(self, tid):
    try:
      return _FakeResponse(200, self.client.recall(tid))
    except Exception as exc:
      return _FakeResponse(getattr(exc, "status", 0) or 0, {})

  def search(self, q):
    return _FakeResponse(200, self.client.search_memory(
      q, project_id=self.cfg["project"]))

  def briefing(self, key=None):
    if key:
      return self.raw.briefing(key=key)
    return _FakeResponse(200, self.client.get_briefing(self.cfg["project"]))

  def timeline(self, limit=50, cursor=None):
    return _FakeResponse(200, self.client.get_timeline(
      self.cfg["project"], limit=limit, cursor=cursor))

  def handover(self, session_id):
    return _FakeResponse(200, self.client.create_handover(
      self.cfg["project"], session_id))

  # -- continuity ----------------------------------------------------

  def _client_for(self, key):
    if not key or key == self.cfg["agent_key"]:
      return self.client
    client = self.TymelineClient(
      key, self.cfg["agent_b_id"], base_url=self.cfg["base_url"],
      spool_path=False, max_retries=0, backoff_base=0.01)
    client.http = httpx.Client(base_url=self.cfg["base_url"], timeout=10,
                  trust_env=False)
    return client

  def create_session(self, key=None):
    try:
      return _FakeResponse(201, self._client_for(key).create_session(
        self.cfg["project"]))
    except Exception as exc:
      return _FakeResponse(getattr(exc, "status", 0) or 0,
                 {"message": str(exc)})

  def structured_handover(self, session_id, body, key=None):
    from tymeline_sdk import TymelineHandoverValidationError
    try:
      result = self._client_for(key).create_structured_handover(
        session_id, body, project_id=self.cfg["project"])
      return _FakeResponse(200 if result.get("duplicate") else 201, result)
    except TymelineHandoverValidationError as exc:
      return _FakeResponse(422, {
        "code": exc.code, "message": exc.message,
        "request_id": exc.request_id,
        "missing_fields": exc.missing_fields,
        "unknown_ids": exc.unknown_ids,
        "invalid_fields": exc.invalid_fields})
    except Exception as exc:
      return _FakeResponse(getattr(exc, "status", 0) or 0,
                 {"message": getattr(exc, "message", str(exc))})

  def session_handover(self, session_id, key=None):
    try:
      return _FakeResponse(200, self._client_for(key)
                 .get_session_handover(session_id))
    except Exception as exc:
      return _FakeResponse(getattr(exc, "status", 0) or 0, {})

  def latest_handover(self, key=None):
    try:
      return _FakeResponse(200, self._client_for(key)
                 .get_latest_handover(self.cfg["project"]))
    except Exception as exc:
      return _FakeResponse(getattr(exc, "status", 0) or 0, {})

  def list_sessions(self, state=None, key=None):
    try:
      return _FakeResponse(200, self._client_for(key).list_sessions(
        self.cfg["project"], state=state))
    except Exception as exc:
      return _FakeResponse(getattr(exc, "status", 0) or 0, {})

  def sweep(self):
    human = self.TymelineClient(
      self.cfg["human_key"], self.cfg["human_id"],
      base_url=self.cfg["base_url"], spool_path=False,
      max_retries=0, backoff_base=0.01)
    human.http = httpx.Client(base_url=self.cfg["base_url"], timeout=10,
                 trust_env=False)
    try:
      return _FakeResponse(200, human.sweep_sessions(self.cfg["project"]))
    except Exception as exc:
      return _FakeResponse(getattr(exc, "status", 0) or 0,
                 {"message": getattr(exc, "message", str(exc))})

  def resume_view(self, key=None):
    info = self._client_for(key).resume(self.cfg["project"])
    return {
      "briefing": info["briefing"],
      "latest_handover_id": (info["latest_handover"] or {}).get("handover_id"),
      "outstanding": info["outstanding"],
      "next_agent_instructions": info["next_agent_instructions"],
      "partial_warning": info["partial_warning"],
      "orphaned_sessions": info["orphaned_sessions"],
    }


class _FakeResponse:
  def __init__(self, status_code, payload, headers=None):
    self.status_code = status_code
    self._payload = payload
    self.headers = headers or {}

  def json(self):
    return self._payload


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def error_shape(resp):
  body = resp.json()
  return (isinstance(body, dict) and "code" in body and "message" in body
      and "request_id" in body)


class SkipScenario(Exception):
  """Raised by a scenario that cannot run in this mode (e.g. it needs a
  spawn-mode hosted vault or OAuth provisioning). Distinct from a
  failure: a provisioning error in spawn mode is a contract deviation
  and raises AssertionError instead."""


# ---------------------------------------------------------------------------
# identity helpers (raw REST + OAuth; adapter-independent)
# ---------------------------------------------------------------------------

def _json(resp):
  try:
    return resp.json()
  except Exception:
    return {}


def _pick(d, *keys):
  if isinstance(d, dict):
    for k in keys:
      if d.get(k) is not None:
        return d[k]
  return None


def jreq(http, method, path, key=None, bearer=None, body=None, params=None,
     headers=None):
  h = {}
  if key:
    h["X-API-Key"] = key
  if bearer:
    h["Authorization"] = f"Bearer {bearer}"
  if headers:
    h.update(headers)
  return http.request(method, path, json=body, headers=h, params=params)


def create_agent(http, human_key, agent_id, scopes=("read", "write"),
         kind="agent", project_scopes=None):
  """POST /v1/agents (human admin only). Registered scopes bound what
  keys may later be issued, so promote-propose cases register it here."""
  body = {"agent_id": agent_id, "kind": kind, "scopes": list(scopes)}
  if project_scopes is not None:
    body["project_scopes"] = project_scopes
  resp = jreq(http, "POST", "/v1/agents", key=human_key, body=body)
  if resp.status_code not in (200, 201) and resp.status_code in (400, 422):
    # Tolerate servers that name the id field differently; a 400/422
    # created nothing, so retrying with another shape is safe.
    for alt in ({"id": agent_id, "kind": kind, "scopes": list(scopes)},
          {"principal_id": agent_id, "kind": kind,
           "scopes": list(scopes)},
          {"agent_id": agent_id}):
      resp = jreq(http, "POST", "/v1/agents", key=human_key, body=alt)
      if resp.status_code in (200, 201):
        break
  check(resp.status_code in (200, 201),
     f"create agent {agent_id} -> {resp.status_code}: {_json(resp)}")
  return resp


def issue_key(http, human_key, agent_id, scopes, projects=None,
       project_scopes=None):
  body = {"scopes": list(scopes)}
  if projects is not None:
    body["projects"] = list(projects)
  if project_scopes is not None:
    body["project_scopes"] = project_scopes
  return jreq(http, "POST", f"/v1/agents/{agent_id}/keys",
        key=human_key, body=body)


def must_issue(http, human_key, agent_id, scopes, projects=None,
        project_scopes=None):
  resp = issue_key(http, human_key, agent_id, scopes, projects=projects,
           project_scopes=project_scopes)
  check(resp.status_code in (200, 201),
     f"issue key {list(scopes)} for {agent_id} -> {resp.status_code}: "
     f"{_json(resp)}")
  d = _json(resp)
  key_id = _pick(d, "key_id", "id")
  api_key = _pick(d, "api_key", "key", "secret")
  check(key_id, f"key issuance response lacks key_id: {d}")
  check(api_key, f"key issuance response lacks api_key: {d}")
  return key_id, api_key


def write_event(http, key, agent_id, project, title, session_id=None,
        sections=None):
  body = {"project_id": project, "agent_id": agent_id, "title": title,
      "sections": sections or SECTIONS, "type": "timeline_event",
      "status": "completed", "sensitivity": "normal",
      "session_id": session_id}
  return jreq(http, "POST", "/v1/events", key=key, body=body,
        headers={"Idempotency-Key": uuid.uuid4().hex})


def must_write(http, key, agent_id, project, title, session_id=None,
        sections=None):
  resp = write_event(http, key, agent_id, project, title,
            session_id=session_id, sections=sections)
  check(resp.status_code in (200, 201),
     f"write '{title}' as {agent_id} -> {resp.status_code}: {_json(resp)}")
  return resp.json()["tymeline_id"]


def propose(http, key, source_id):
  return jreq(http, "POST", "/v1/promotions", key=key,
        body={"source_ids": [source_id],
           "target_file": "CROSS_PROJECT_MEMORY.md",
           "reason": "conformance identity"})


def get_state(http, project, key=None, bearer=None):
  return jreq(http, "GET", f"/v1/projects/{project}/state",
        key=key, bearer=bearer)


def mcp_probe(cfg, bearer):
  """One MCP HTTP request; the auth wrapper answers 401 before any MCP
  handling when the credential is invalid, so this probes credential
  acceptance (API key or OAuth token) without side effects."""
  http = httpx.Client(base_url=cfg["mcp_base_url"], timeout=10,
            trust_env=False)
  return http.post("/mcp",
           json={"jsonrpc": "2.0", "id": 1, "method": "tools/list",
              "params": {}},
           headers={"Authorization": f"Bearer {bearer}",
               "Accept": "application/json, text/event-stream"})


# -- OAuth 2.0 authorization-code + PKCE helpers ---------------------------

def _pkce_pair():
  verifier = secrets.token_urlsafe(48)
  digest = hashlib.sha256(verifier.encode()).digest()
  challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
  return verifier, challenge


def oauth_authorize(http, oauth, scope, password=None):
  """GET the login form (asserted), then POST credentials. Returns
  (response, verifier, state); the caller decides what the response
  must look like (redirect with code, or refusal)."""
  verifier, challenge = _pkce_pair()
  state = uuid.uuid4().hex[:12]
  params = {"response_type": "code", "client_id": oauth["client_id"],
       "redirect_uri": oauth["redirect_uri"], "scope": scope,
       "state": state, "code_challenge": challenge,
       "code_challenge_method": "S256"}
  form_page = http.get("/oauth/authorize", params=params)
  check(form_page.status_code == 200,
     f"GET /oauth/authorize -> {form_page.status_code}")
  check("<form" in form_page.text.lower()
     and "password" in form_page.text.lower(),
     "GET /oauth/authorize did not return an HTML login form")
  form = {"username": oauth["username"],
      "password": oauth["password"] if password is None else password,
      "client_id": oauth["client_id"],
      "redirect_uri": oauth["redirect_uri"],
      "code_challenge": challenge, "code_challenge_method": "S256",
      "scope": scope, "state": state, "approve": "yes"}
  return http.post("/oauth/authorize", data=form), verifier, state


def code_from_redirect(resp, state):
  check(resp.status_code in (301, 302, 303, 307, 308),
     f"POST /oauth/authorize -> {resp.status_code}, expected a "
     f"redirect carrying the code: {resp.text[:200]}")
  loc = resp.headers.get("location", "")
  qs = parse_qs(urlparse(loc).query)
  check("code" in qs, f"authorize redirect lacks code: {loc}")
  check(qs.get("state", [None])[0] == state,
     f"authorize redirect state mismatch: {loc}")
  return qs["code"][0]


def oauth_exchange(http, oauth, code, verifier):
  return http.post("/oauth/token", data={
    "grant_type": "authorization_code", "code": code,
    "code_verifier": verifier, "redirect_uri": oauth["redirect_uri"],
    "client_id": oauth["client_id"]})


def oauth_refresh(http, oauth, refresh_token):
  return http.post("/oauth/token", data={
    "grant_type": "refresh_token", "refresh_token": refresh_token,
    "client_id": oauth["client_id"]})


def oauth_full(http, oauth, scope):
  resp, verifier, state = oauth_authorize(http, oauth, scope)
  code = code_from_redirect(resp, state)
  tok_resp = oauth_exchange(http, oauth, code, verifier)
  check(tok_resp.status_code == 200,
     f"POST /oauth/token -> {tok_resp.status_code}: {_json(tok_resp)}")
  tok = _json(tok_resp)
  check(tok.get("access_token") and tok.get("refresh_token"),
     f"token response lacks access/refresh token: {tok}")
  if tok.get("token_type") is not None:
    check(str(tok["token_type"]).lower() == "bearer",
       f"token_type is not Bearer: {tok['token_type']}")
  return tok


def run_scenarios(adapter, cfg):
  raw = RawAdapter(cfg)
  out = []

  def scenario(cid, name, fn, sdk_only=False):
    if sdk_only and not adapter.sdk_features:
      out.append(Result(cid, name, "skipped", "SDK-only scenario"))
      return
    try:
      fn()
      out.append(Result(cid, name, "pass"))
    except SkipScenario as exc:
      out.append(Result(cid, name, "skipped", str(exc)))
    except AssertionError as exc:
      out.append(Result(cid, name, "fail", str(exc)))
    except Exception as exc: # noqa: BLE001 - report, don't crash suite
      out.append(Result(cid, name, "fail", f"{type(exc).__name__}: {exc}"))

  def c01():
    resp = raw.req("GET", f"/v1/projects/{cfg['project']}/state")
    check(resp.status_code == 401, f"expected 401, got {resp.status_code}")
    check(error_shape(resp), "401 body lacks {code,message,request_id}")
    resp = raw.req("GET", f"/v1/projects/{cfg['project']}/state",
            key="tym_forged-key")
    check(resp.status_code == 401, "forged key must be rejected (negative control)")

  def c02():
    resp = adapter.write("Readonly write attempt", key=cfg["readonly_key"],
               agent_id=cfg["readonly_id"])
    check(resp.status_code == 403, f"expected 403, got {resp.status_code}")

  def c03():
    resp = adapter.write("Spoofed authorship", agent_id=cfg["agent_b_id"])
    check(resp.status_code == 403, f"expected 403, got {resp.status_code}")

  state = {}

  def c04():
    sections = dict(SECTIONS, Action=f"Roundtrip token {TOKEN}.")
    resp = adapter.write("Conformance roundtrip", sections=sections)
    check(resp.status_code in (200, 201), f"write failed: {resp.status_code}")
    tid = resp.json()["tymeline_id"]
    state["tid"] = tid
    rec = adapter.recall(tid)
    check(rec.status_code == 200, f"recall failed: {rec.status_code}")
    body = rec.json()
    check(body["sections"]["Action"] == f"Roundtrip token {TOKEN}.",
       "recalled sections differ from written sections")
    check(body["frontmatter"].get("content_sha256"), "no content_sha256")
    check(body.get("path"), "no provenance path")

  def c05():
    key = f"conf-idem-{TOKEN}"
    first = adapter.write("Idempotency probe", idempotency_key=key)
    second = adapter.write("Idempotency probe", idempotency_key=key)
    check(first.json()["tymeline_id"] == second.json()["tymeline_id"],
       "duplicate submission created a second record")
    check(second.json().get("duplicate") is True, "second ack not marked duplicate")

  def c06():
    resp = adapter.search(TOKEN)
    check(resp.status_code == 200, f"search failed: {resp.status_code}")
    results = resp.json()["results"]
    check(any(r["tymeline_id"] == state.get("tid") for r in results),
       "written record not found by search")
    hit = next(r for r in results if r["tymeline_id"] == state["tid"])
    check(hit.get("path") and hit.get("provenance"),
       "search hit lacks path/provenance")

  def c07():
    sections = dict(SECTIONS, Action=f"Global pattern {TOKEN}.")
    resp = adapter.write("Promotion candidate", sections=sections,
               sensitivity="sensitive")
    tid = resp.json()["tymeline_id"]
    prop = raw.req("POST", "/v1/promotions", key=cfg["agent_key"],
            body={"source_ids": [tid],
               "target_file": "CROSS_PROJECT_MEMORY.md",
               "reason": "conformance"})
    check(prop.status_code == 201, f"propose failed: {prop.status_code}")
    approval_id = prop.json()["id"]
    pending = raw.req("GET", "/v1/approvals", key=cfg["human_key"],
             params={"status": "pending"}).json()["approvals"]
    check(any(a["id"] == approval_id for a in pending), "approval not pending")
    attempt = raw.req("POST", f"/v1/approvals/{approval_id}/approve",
             key=cfg["agent_key"], body={"reason": "agent attempt"})
    check(attempt.status_code == 403,
       f"agent approval must be 403, got {attempt.status_code}")
    decided = raw.req("POST", f"/v1/approvals/{approval_id}/approve",
             key=cfg["human_key"], body={"reason": "reviewed"})
    check(decided.status_code == 200, f"human approve failed: {decided.status_code}")

  def c08():
    marker = f"CONF-TASK-{TOKEN}"
    sections = dict(SECTIONS, **{"Outstanding actions": marker})
    resp = adapter.write("Continuity source", sections=sections,
               session_id=f"SES-CONF-{TOKEN}")
    check(resp.status_code in (200, 201), "continuity write failed")
    ho = adapter.handover(f"SES-CONF-{TOKEN}")
    check(ho.status_code == 200, f"handover failed: {ho.status_code}")
    brief = adapter.briefing(key=cfg["agent_b_key"]).json()
    texts = [o["text"] for o in brief["outstanding_actions"]]
    check(marker in texts, "second agent's briefing lacks the outstanding action")

  def c09():
    brief = adapter.briefing().json()
    for field in ("decisions_in_force", "outstanding_actions", "blockers",
           "stale", "generated_from", "recommended_next_action"):
      check(field in brief, f"briefing missing {field}")

  def c10():
    resp = raw.req("POST", "/v1/verify", key=cfg["agent_key"])
    check(resp.status_code == 200 and resp.json().get("ok") is True,
       f"verify not ok: {resp.json()}")

  def c11():
    resp = adapter.write("Invalid status", status="not-a-status")
    check(resp.status_code == 422, f"expected 422, got {resp.status_code}")
    if adapter.name == "raw":
      check(error_shape(resp), "422 body lacks error model")

  def c12():
    for i in range(3):
      adapter.write(f"Pagination filler {i} {TOKEN}")
    page1 = adapter.timeline(limit=2).json()
    check(len(page1["items"]) == 2, "first page size wrong")
    check(page1["next_cursor"], "no next_cursor on first page")
    page2 = adapter.timeline(limit=2, cursor=page1["next_cursor"]).json()
    ids1 = {i["tymeline_id"] for i in page1["items"]}
    ids2 = {i["tymeline_id"] for i in page2["items"]}
    check(not ids1 & ids2, "pages overlap")

  def c14():
    secret = "sk-conformance1234567890abcdef"
    sections = dict(SECTIONS, Execution=f"Deployed with {secret} inline.")
    resp = adapter.write("Redaction probe", sections=sections)
    tid = resp.json()["tymeline_id"]
    rec = adapter.recall(tid).json()
    blob = json.dumps(rec)
    check(secret not in blob, "secret persisted in the vault record")
    check("REDACTED" in blob, "redaction marker missing")

  def c15():
    from tymeline_sdk import TymelineClient
    spool = Path(tempfile.mkdtemp(prefix="tymeline-conf-offline-")) / "spool.jsonl"
    dead = TymelineClient(cfg["agent_key"], cfg["agent_id"],
               base_url="http://127.0.0.1:9", spool_path=str(spool),
               max_retries=0, timeout=1.0)
    dead.http = httpx.Client(base_url="http://127.0.0.1:9", timeout=1.0,
                 trust_env=False)
    marker = f"OFFLINE-{TOKEN}"
    ack = dead.remember(cfg["project"], "timeline_event",
              dict(SECTIONS, Action=marker), title="Offline write")
    check(ack.get("spooled") is True, f"write was not spooled: {ack}")
    live = TymelineClient(cfg["agent_key"], cfg["agent_id"],
               base_url=cfg["base_url"], spool_path=str(spool),
               max_retries=1, backoff_base=0.05)
    live.http = httpx.Client(base_url=cfg["base_url"], timeout=10,
                 trust_env=False)
    report = live.flush_spool()
    check(report["replayed"] == 1 and report["remaining"] == 0,
       f"flush report wrong: {report}")
    again = live.flush_spool()
    check(again["replayed"] == 0, "second flush replayed a duplicate")
    hits = live.search_memory(marker, project_id=cfg["project"])["results"]
    check(len(hits) == 1, f"expected exactly one replayed record, got {len(hits)}")

  # -- identity scenarios (C16-C22) --------------------------------
  # Identity behaviour is a server contract, exercised over raw REST (and
  # the OAuth endpoints) identically for every adapter. Agent ids are
  # unique per adapter run so adapters sharing one vault never collide.

  def uid(prefix):
    return f"{prefix}-{adapter.name}-{TOKEN}-{uuid.uuid4().hex[:6]}"

  def oauth_guard():
    if cfg.get("oauth_error"):
      raise AssertionError(
        f"OAuth provisioning failed in spawn mode: {cfg['oauth_error']}")
    if not cfg.get("oauth"):
      raise SkipScenario("needs spawn-mode OAuth provisioning")

  def c16():
    if cfg.get("hosted_error"):
      raise AssertionError(
        f"hosted vault provisioning failed: {cfg['hosted_error']}")
    if not cfg.get("hosted_base_url"):
      raise SkipScenario("needs spawn mode (hosted vault)")
    http, human = raw.http, cfg["human_key"]
    # Registry administration is human-only.
    attempt = jreq(http, "POST", "/v1/agents", key=cfg["agent_key"],
            body={"agent_id": uid("c16-nope"), "kind": "agent"})
    check(attempt.status_code == 403,
       f"agent creating an agent -> {attempt.status_code}, expected 403")
    aid = uid("c16-agent")
    create_agent(http, human, aid)
    listing = jreq(http, "GET", "/v1/agents", key=human)
    check(listing.status_code == 200,
       f"GET /v1/agents -> {listing.status_code}")
    entries = _json(listing)
    entries = entries.get("agents", entries) if isinstance(entries, dict) \
      else entries
    ids = {_pick(e, "agent_id", "id", "principal_id")
        for e in entries if isinstance(e, dict)}
    check(aid in ids, f"created agent {aid} missing from GET /v1/agents")
    # Key issuance is human-admin too, and promote is never issuable
    # to an agent principal .
    self_issue = issue_key(http, cfg["agent_key"], aid, ["read"])
    check(self_issue.status_code == 403,
       f"agent issuing a key -> {self_issue.status_code}, expected 403")
    refused = issue_key(http, human, aid, ["read", "write", "promote"])
    check(refused.status_code == 403,
       f"promote issuance to agent -> {refused.status_code}, expected 403")
    # Local vault: a write key holds promote-propose by default
    # so it may propose without an explicit grant.
    _, wkey = must_issue(http, human, aid, ["read", "write"])
    tid = must_write(http, wkey, aid, cfg["project"], "C16 local source")
    prop = propose(http, wkey, tid)
    check(prop.status_code == 201,
       f"local write-key propose -> {prop.status_code}, expected 201 "
       f"(local promote-propose default grant)")
    # An explicit promote-propose grant also proposes locally.
    aid2 = uid("c16-agent2")
    create_agent(http, human, aid2,
           scopes=("read", "write", "promote-propose"))
    _, pkey = must_issue(http, human, aid2,
               ["read", "write", "promote-propose"])
    tid2 = must_write(http, pkey, aid2, cfg["project"],
             "C16 local explicit source")
    check(propose(http, pkey, tid2).status_code == 201,
       "local explicit promote-propose propose failed")
    # Hosted vault: promote-propose is explicit-only.
    hhttp = httpx.Client(base_url=cfg["hosted_base_url"], timeout=10,
               trust_env=False)
    hhuman = cfg["hosted_human_key"]
    haid = uid("c16-hosted")
    create_agent(hhttp, hhuman, haid,
           scopes=("read", "write", "promote-propose"))
    hrefused = issue_key(hhttp, hhuman, haid, ["read", "write", "promote"])
    check(hrefused.status_code == 403,
       f"hosted promote issuance to agent -> {hrefused.status_code}, "
       f"expected 403")
    _, hwkey = must_issue(hhttp, hhuman, haid, ["read", "write"])
    htid = must_write(hhttp, hwkey, haid, cfg["project"],
             "C16 hosted source")
    hprop = propose(hhttp, hwkey, htid)
    check(hprop.status_code == 403,
       f"hosted write-only propose -> {hprop.status_code}, expected "
       f"403 (explicit promote-propose grant only)")
    _, hpkey = must_issue(hhttp, hhuman, haid,
               ["read", "write", "promote-propose"])
    htid2 = must_write(hhttp, hpkey, haid, cfg["project"],
              "C16 hosted explicit source")
    check(propose(hhttp, hpkey, htid2).status_code == 201,
       "hosted explicit promote-propose propose failed")

  def c17():
    http, human = raw.http, cfg["human_key"]
    aid = uid("c17-agent")
    create_agent(http, human, aid)
    kid1, k1 = must_issue(http, human, aid, ["read", "write"])
    check(get_state(http, cfg["project"], key=k1).status_code == 200,
       "pre-rotation key does not work")
    t0 = time.time()
    rot = jreq(http, "POST", f"/v1/agents/{aid}/keys/{kid1}/rotate",
          key=human, body={"grace_seconds": 2})
    check(rot.status_code in (200, 201),
       f"rotate -> {rot.status_code}: {_json(rot)}")
    kid2, k2 = _pick(_json(rot), "key_id", "id"), \
      _pick(_json(rot), "api_key", "key", "secret")
    check(k2 and k2 != k1, "rotation did not return a distinct new key")
    check(kid2 and kid2 != kid1, "rotation did not return a new key_id")
    check(get_state(http, cfg["project"], key=k1).status_code == 200,
       "old key rejected during grace")
    check(get_state(http, cfg["project"], key=k2).status_code == 200,
       "new key rejected during grace")
    wait = t0 + 3.0 - time.time()
    if wait > 0:
      time.sleep(wait)
    check(get_state(http, cfg["project"], key=k1).status_code == 401,
       "old key still accepted after grace expired")
    check(get_state(http, cfg["project"], key=k2).status_code == 200,
       "new key rejected after grace expired")

  def c18():
    if cfg.get("mcp_error"):
      raise AssertionError(
        f"MCP HTTP server failed to start: {cfg['mcp_error']}")
    http, human = raw.http, cfg["human_key"]
    aid = uid("c18-agent")
    create_agent(http, human, aid)
    kid, key = must_issue(http, human, aid, ["read", "write"])
    check(get_state(http, cfg["project"], key=key).status_code == 200,
       "fresh key does not work")
    if cfg.get("mcp_base_url"):
      pre = mcp_probe(cfg, key)
      check(pre.status_code != 401,
         "MCP HTTP rejected a live key (401)")
    dele = jreq(http, "DELETE", f"/v1/agents/{aid}/keys/{kid}", key=human)
    check(dele.status_code in (200, 204),
       f"DELETE key -> {dele.status_code}: {_json(dele)}")
    t0 = time.time()
    resp = get_state(http, cfg["project"], key=key)
    elapsed = time.time() - t0
    check(resp.status_code == 401,
       f"revoked key REST -> {resp.status_code}, expected 401")
    check(elapsed < 1.0, f"revocation took {elapsed:.2f}s to take effect")
    w = write_event(http, key, aid, cfg["project"], "C18 revoked write")
    check(w.status_code == 401,
       f"revoked key write -> {w.status_code}, expected 401")
    if cfg.get("mcp_base_url"):
      post = mcp_probe(cfg, key)
      check(post.status_code == 401,
         f"revoked key MCP HTTP -> {post.status_code}, expected 401")

  def c19():
    if not cfg.get("spawn_mode"):
      raise SkipScenario("needs spawn-mode second project")
    http, human = raw.http, cfg["human_key"]
    proj_a, proj_b = cfg["project"], cfg["project_b"]
    marker_b = f"C19-B-{TOKEN}-{uuid.uuid4().hex[:6]}"
    tid_b = must_write(http, cfg["agent_b_key"], cfg["agent_b_id"], proj_b,
              "C19 project B record",
              sections=dict(SECTIONS, Action=marker_b))
    aid = uid("c19-agent")
    create_agent(http, human, aid)
    _, key = must_issue(http, human, aid, ["read", "write"],
              projects=[proj_a])
    tid_a = must_write(http, key, aid, proj_a, "C19 project A record")
    check(get_state(http, proj_a, key=key).status_code == 200,
       "scoped key cannot read its own project")
    check(jreq(http, "GET", f"/v1/events/{tid_a}",
          key=key).status_code == 200,
       "scoped key cannot recall its own project's record")
    w = write_event(http, key, aid, proj_b, "C19 cross-project write")
    check(w.status_code == 403,
       f"scoped write to project B -> {w.status_code}, expected 403")
    check(get_state(http, proj_b, key=key).status_code == 403,
       "scoped key read project B state")
    check(jreq(http, "GET", f"/v1/projects/{proj_b}/timeline",
          key=key).status_code == 403,
       "scoped key read project B timeline")
    check(jreq(http, "GET", f"/v1/events/{tid_b}",
          key=key).status_code == 403,
       "scoped key recalled a project B record")
    scoped_search = jreq(http, "GET", "/v1/search", key=key,
               params={"q": marker_b, "project_id": proj_b})
    check(scoped_search.status_code == 403,
       f"scoped search in project B -> {scoped_search.status_code}, "
       f"expected 403")
    leak = jreq(http, "GET", "/v1/search", key=key,
          params={"q": marker_b})
    check(leak.status_code == 200, f"unfiltered search -> {leak.status_code}")
    leaked = [r for r in _json(leak).get("results", [])
         if r.get("tymeline_id") == tid_b]
    check(not leaked, "unfiltered search leaked a project B record")
    # project_scopes variant: per-project scope levels on one key
    # (read-only in B, read/write in A). Feasibility depends on the
    # server accepting the project_scopes shape; enforcement, when
    # accepted, is asserted strictly.
    aid2 = uid("c19-ps-agent")
    ps = {proj_a: ["read", "write"], proj_b: ["read"]}
    create_agent(http, human, aid2, project_scopes=ps)
    resp = issue_key(http, human, aid2, ["read", "write"],
             project_scopes=ps)
    if resp.status_code not in (200, 201):
      state["c19_note"] = (f"project_scopes issuance rejected "
                 f"({resp.status_code}); variant not feasible")
      return
    _, pskey = _pick(_json(resp), "key_id", "id"), \
      _pick(_json(resp), "api_key", "key", "secret")
    check(pskey, f"project_scopes issuance lacks api_key: {_json(resp)}")
    check(get_state(http, proj_b, key=pskey).status_code == 200,
       "project_scopes key cannot read project B")
    wb = write_event(http, pskey, aid2, proj_b, "C19 ps B write")
    check(wb.status_code == 403,
       f"project_scopes write to read-only project B -> "
       f"{wb.status_code}, expected 403")
    must_write(http, pskey, aid2, proj_a, "C19 ps A write")

  def c20():
    oauth_guard()
    if cfg.get("mcp_error"):
      raise AssertionError(
        f"MCP HTTP server failed to start: {cfg['mcp_error']}")
    http, oauth = raw.http, cfg["oauth"]
    scope = "read write promote"
    # Wrong password: no code may be issued.
    bad, _, _ = oauth_authorize(http, oauth, scope,
                  password="wrong-password-xyz")
    loc = bad.headers.get("location", "")
    check(not (bad.status_code in (301, 302, 303, 307, 308)
          and "code=" in loc),
       "wrong password issued an authorization code")
    # Wrong PKCE verifier: rejected, no tokens.
    resp, _verifier, st = oauth_authorize(http, oauth, scope)
    code = code_from_redirect(resp, st)
    wrong = oauth_exchange(http, oauth, code, "wrong-verifier-" + "x" * 40)
    check(wrong.status_code in (400, 401),
       f"wrong verifier -> {wrong.status_code}, expected 400/401")
    check(not _json(wrong).get("access_token"),
       "wrong verifier yielded an access token")
    # Correct flow.
    resp, verifier, st = oauth_authorize(http, oauth, scope)
    code = code_from_redirect(resp, st)
    tok_resp = oauth_exchange(http, oauth, code, verifier)
    check(tok_resp.status_code == 200,
       f"token exchange -> {tok_resp.status_code}: {_json(tok_resp)}")
    tok = _json(tok_resp)
    check(tok.get("access_token") and tok.get("refresh_token"),
       f"token response lacks access/refresh token: {tok}")
    # Codes are single-use.
    reuse = oauth_exchange(http, oauth, code, verifier)
    check(reuse.status_code in (400, 401),
       f"authorization code reuse -> {reuse.status_code}, "
       f"expected 400/401")
    # The access token works as a bearer credential on REST and MCP.
    r = get_state(http, cfg["project"], bearer=tok["access_token"])
    check(r.status_code == 200,
       f"OAuth bearer on REST -> {r.status_code}")
    if cfg.get("mcp_base_url"):
      mp = mcp_probe(cfg, tok["access_token"])
      check(mp.status_code != 401,
         "OAuth bearer rejected by MCP HTTP (401)")
    # Refresh rotates; reusing the old refresh token revokes the family.
    r2 = oauth_refresh(http, oauth, tok["refresh_token"])
    check(r2.status_code == 200,
       f"refresh -> {r2.status_code}: {_json(r2)}")
    tok2 = _json(r2)
    check(tok2.get("refresh_token")
       and tok2["refresh_token"] != tok["refresh_token"],
       "refresh did not rotate the refresh token")
    check(tok2.get("access_token"), "refresh response lacks access token")
    reuse_r = oauth_refresh(http, oauth, tok["refresh_token"])
    check(reuse_r.status_code in (400, 401),
       f"refresh-token reuse -> {reuse_r.status_code}, "
       f"expected 400/401")
    after = oauth_refresh(http, oauth, tok2["refresh_token"])
    check(after.status_code in (400, 401),
       f"refresh after reuse -> {after.status_code}, expected "
       f"400/401 (token family revoked)")

  def c21():
    oauth_guard()
    http, oauth = raw.http, cfg["oauth"]
    tid = must_write(http, cfg["agent_key"], cfg["agent_id"],
             cfg["project"], "C21 promotion candidate")
    prop = propose(http, cfg["agent_key"], tid)
    check(prop.status_code == 201,
       f"agent propose -> {prop.status_code}: {_json(prop)}")
    approval_id = _pick(_json(prop), "id", "approval_id")
    check(approval_id, f"promotion response lacks approval id: {_json(prop)}")
    attempt = jreq(http, "POST", f"/v1/approvals/{approval_id}/approve",
            key=cfg["agent_key"], body={"reason": "agent attempt"})
    check(attempt.status_code == 403,
       f"agent key approve -> {attempt.status_code}, expected 403")
    tok_rw = oauth_full(http, oauth, "read write")
    attempt2 = jreq(http, "POST", f"/v1/approvals/{approval_id}/approve",
            bearer=tok_rw["access_token"],
            body={"reason": "oauth without promote"})
    check(attempt2.status_code == 403,
       f"OAuth token without promote approving -> "
       f"{attempt2.status_code}, expected 403")
    tok_p = oauth_full(http, oauth, "read write promote")
    decided = jreq(http, "POST", f"/v1/approvals/{approval_id}/approve",
            bearer=tok_p["access_token"],
            body={"reason": "oauth human review"})
    check(decided.status_code == 200,
       f"OAuth promote approve -> {decided.status_code}: "
       f"{_json(decided)}")
    if _json(decided).get("status") is not None:
      check(_json(decided)["status"] == "approved",
         f"approval status not approved: {_json(decided)}")
    approved = jreq(http, "GET", "/v1/approvals", key=cfg["human_key"],
            params={"status": "approved"})
    check(any(a.get("id") == approval_id
         for a in _json(approved).get("approvals", [])),
       "OAuth-approved promotion not listed as approved")

  def c22():
    http, human = raw.http, cfg["human_key"]
    aid = uid("c22-agent")
    create_agent(http, human, aid)
    _, key = must_issue(http, human, aid, ["read", "write"])
    sess = jreq(http, "POST", "/v1/sessions", key=key,
          body={"project_id": cfg["project"]})
    check(sess.status_code in (200, 201),
       f"create session -> {sess.status_code}: {_json(sess)}")
    sid = _pick(_json(sess), "session_id", "id")
    check(sid, f"session response lacks session_id: {_json(sess)}")
    tid = must_write(http, key, aid, cfg["project"], "C22 session event",
             session_id=sid)
    rec = jreq(http, "GET", f"/v1/events/{tid}", key=key)
    check(rec.status_code == 200, f"recall session event -> {rec.status_code}")
    check(rec.json()["frontmatter"].get("session_id") == sid,
       "event frontmatter session_id does not match issued session")
    end = jreq(http, "POST", f"/v1/sessions/{sid}/end", key=key, body={})
    check(end.status_code in (200, 204),
       f"end session -> {end.status_code}: {_json(end)}")
    if _json(end).get("status") is not None:
      check(_json(end)["status"] == "ended",
         f"session status not ended: {_json(end)}")
    # Session issuance requires write scope for the project.
    ro = jreq(http, "POST", "/v1/sessions", key=cfg["readonly_key"],
         body={"project_id": cfg["project"]})
    check(ro.status_code == 403,
       f"read-only session create -> {ro.status_code}, expected 403")
    if cfg.get("spawn_mode"):
      aid_s = uid("c22-scoped")
      create_agent(http, human, aid_s)
      _, ks = must_issue(http, human, aid_s, ["read", "write"],
                projects=[cfg["project"]])
      bad_sess = jreq(http, "POST", "/v1/sessions", key=ks,
              body={"project_id": cfg["project_b"]})
      check(bad_sess.status_code == 403,
         f"session for out-of-scope project -> "
         f"{bad_sess.status_code}, expected 403")
    # A disabled agent loses access immediately, sessions included.
    aid_d = uid("c22-disabled")
    create_agent(http, human, aid_d)
    _, kd = must_issue(http, human, aid_d, ["read", "write"])
    ok_sess = jreq(http, "POST", "/v1/sessions", key=kd,
            body={"project_id": cfg["project"]})
    check(ok_sess.status_code in (200, 201),
       f"pre-disable session -> {ok_sess.status_code}")
    patch = jreq(http, "PATCH", f"/v1/agents/{aid_d}", key=human,
           body={"status": "disabled"})
    check(patch.status_code in (200, 204),
       f"disable agent -> {patch.status_code}: {_json(patch)}")
    after = jreq(http, "POST", "/v1/sessions", key=kd,
           body={"project_id": cfg["project"]})
    check(after.status_code in (401, 403),
       f"disabled agent session -> {after.status_code}, "
       f"expected 401/403")
    read = get_state(http, cfg["project"], key=kd)
    check(read.status_code in (401, 403),
       f"disabled agent read -> {read.status_code}, expected 401/403")

  # -- continuity scenarios (C23-C25) --------------------------------
  # Structured handovers, orphan partials and the continuity briefing,
  # exercised through each adapter's continuity surface (SDK methods
  # where the adapter has them, raw REST otherwise).

  def full_handover(**overrides):
    body = {"completed": [], "in_progress": [], "decisions": [],
        "blockers": [], "outstanding": [],
        "next_agent_instructions": "Continue the conformance work."}
    body.update(overrides)
    return body

  def open_session(key=None):
    resp = adapter.create_session(key=key)
    check(resp.status_code in (200, 201),
       f"create session -> {resp.status_code}: {_json(resp)}")
    sid = _pick(_json(resp), "session_id", "id")
    check(sid, f"session response lacks session_id: {_json(resp)}")
    return sid

  def c23():
    sid = open_session()
    resp = adapter.write("C23 work", session_id=sid)
    check(resp.status_code in (200, 201), "C23 work write failed")
    tid = resp.json()["tymeline_id"]
    # Incomplete payload: the 422 names every missing field.
    bad = adapter.structured_handover(sid, {"completed": [tid]})
    check(bad.status_code == 422,
       f"incomplete handover -> {bad.status_code}, expected 422")
    missing = _json(bad).get("missing_fields") or []
    check("next_agent_instructions" in missing,
       f"422 missing_fields lacks next_agent_instructions: {missing}")
    if adapter.name == "raw":
      # SDKs fill omitted lists with [] by design; the raw wire
      # contract names every absent required field.
      for field in ("in_progress", "decisions", "blockers",
             "outstanding"):
        check(field in missing,
           f"422 missing_fields lacks {field}: {missing}")
    # Unknown record ids are named, not silently dropped.
    unknown = adapter.structured_handover(
      sid, full_handover(completed=["TYM-UNKNOWN-C23"]))
    check(unknown.status_code == 422,
       f"unknown-id handover -> {unknown.status_code}, expected 422")
    check("TYM-UNKNOWN-C23" in (_json(unknown).get("unknown_ids") or []),
       f"422 unknown_ids lacks the bad id: {_json(unknown)}")
    # A complete handover lands once; a repeat is a duplicate of it.
    body = full_handover(completed=[tid],
               outstanding=[f"C23 follow-up {TOKEN}"])
    first = adapter.structured_handover(sid, body)
    check(first.status_code in (200, 201),
       f"handover -> {first.status_code}: {_json(first)}")
    h1 = _json(first).get("handover_id")
    check(h1, f"handover response lacks handover_id: {_json(first)}")
    check(_json(first).get("partial") is False,
       "agent handover marked partial")
    repeat = adapter.structured_handover(sid, body)
    check(repeat.status_code == 200,
       f"repeat handover -> {repeat.status_code}, expected 200")
    check(_json(repeat).get("duplicate") is True,
       "repeat handover not marked duplicate")
    check(_json(repeat).get("handover_id") == h1,
       "repeat handover created a second record")
    got = adapter.session_handover(sid)
    check(got.status_code == 200
       and _json(got).get("handover_id") == h1,
       f"session handover read-back wrong: {_json(got)}")
    # The chain continues: the next session's handover links back.
    sid2 = open_session()
    resp2 = adapter.write("C23 second session work", session_id=sid2)
    tid2 = resp2.json()["tymeline_id"]
    second = adapter.structured_handover(
      sid2, full_handover(completed=[tid2]))
    check(second.status_code in (200, 201),
       f"second handover -> {second.status_code}: {_json(second)}")
    check(_json(second).get("continues") == [h1],
       f"second handover does not continue the first: {_json(second)}")

  def set_orphan_threshold(seconds):
    """Rewrite session_orphan_threshold_seconds in the spawn vault's
    tymeline.yaml; returns the original bytes for exact restore
    (restoring bytes keeps the manifest consistent)."""
    cfg_path = Path(cfg["vault_path"]) / "tymeline.yaml"
    original = cfg_path.read_bytes()
    text = original.decode("utf-8")
    new_text, count = re.subn(
      r"(?m)^session_orphan_threshold_seconds:\s*\S+",
      f"session_orphan_threshold_seconds: {seconds}", text)
    if count == 0:
      new_text = text.rstrip("\n") + \
        f"\nsession_orphan_threshold_seconds: {seconds}\n"
    cfg_path.write_text(new_text, encoding="utf-8")
    return original

  def c24():
    if not cfg.get("spawn_mode") or not cfg.get("vault_path"):
      raise SkipScenario("needs spawn mode (vault threshold control)")
    marker = f"C24-ORPHAN-{TOKEN}"
    original = set_orphan_threshold(0)
    try:
      sid = open_session()
      task = adapter.write(
        "C24 orphan task", session_id=sid, status="started",
        type_="task",
        sections=dict(SECTIONS, **{"Outstanding actions": marker}))
      check(task.status_code in (200, 201), "C24 task write failed")
      task_id = task.json()["tymeline_id"]
      done = adapter.write("C24 completed step", session_id=sid)
      check(done.status_code in (200, 201), "C24 step write failed")
      swept = adapter.sweep()
      check(swept.status_code == 200,
         f"sweep -> {swept.status_code}: {_json(swept)}")
      check(sid in (_json(swept).get("closed_partial") or []),
         f"sweep did not close the orphan: {_json(swept)}")
      closed = adapter.list_sessions(state="closed-partial")
      listed = {_pick(s, "session_id", "id")
           for s in _json(closed).get("sessions", [])}
      check(sid in listed,
         f"closed-partial listing lacks the orphan: {listed}")
      partial = adapter.session_handover(sid)
      check(partial.status_code == 200,
         f"partial handover read -> {partial.status_code}")
      pbody = _json(partial)
      check(pbody.get("partial") is True,
         f"orphan handover not marked partial: {pbody}")
      check(pbody.get("derived") is True
         and pbody.get("generated_by") == "server-orphan-detection",
         f"partial handover not labelled derived: {pbody}")
      check(marker in (pbody.get("outstanding") or []),
         f"partial handover lacks inferred outstanding: {pbody}")
      check(any(e.get("task_id") == task_id
           for e in pbody.get("in_progress") or []),
         f"partial handover lacks the started task: {pbody}")
      check(done.json()["tymeline_id"] in (pbody.get("completed") or []),
         f"partial handover lacks completed work: {pbody}")
      view = adapter.resume_view()
      check(view["partial_warning"] is True,
         "resume view does not flag the partial handover")
      check(marker in view["outstanding"],
         "resume view lacks the inferred outstanding item")
      check(any(_pick(s, "session_id", "id") == sid
           for s in view["orphaned_sessions"]),
         "briefing orphaned_sessions lacks the orphan")
      # A late write for the closed session is a correction, and a
      # full handover supersedes the partial.
      late = adapter.write("C24 late write", session_id=sid)
      check(late.status_code in (200, 201), "late write failed")
      check(late.json().get("correction_id"),
         f"late write ack lacks correction_id: {late.json()}")
      full = adapter.structured_handover(sid, full_handover(
        completed=[done.json()["tymeline_id"],
              late.json()["tymeline_id"]],
        in_progress=[{"task_id": task_id, "status": "started"}],
        outstanding=[marker],
        next_agent_instructions=f"Finish {marker}."))
      check(full.status_code in (200, 201),
         f"superseding handover -> {full.status_code}: {_json(full)}")
      check(_json(full).get("partial") is False,
         "superseding handover marked partial")
      check(_json(full).get("supersedes") == [pbody.get("handover_id")],
         f"superseding handover does not supersede the partial: "
         f"{_json(full)}")
    finally:
      (Path(cfg["vault_path"]) / "tymeline.yaml").write_bytes(original)
    verify = raw.req("POST", "/v1/verify", key=cfg["agent_key"])
    check(verify.status_code == 200 and verify.json().get("ok") is True,
       f"verify not ok after threshold restore: {verify.json()}")

  def c25():
    marker = f"C25-TRANSFER-{TOKEN}"
    instructions = f"C25: finish {marker} and report back."
    sid_a = open_session()
    task = adapter.write(
      "C25 transfer task", session_id=sid_a, status="started",
      type_="task",
      sections=dict(SECTIONS, **{"Outstanding actions": marker}))
    check(task.status_code in (200, 201), "C25 task write failed")
    task_id = task.json()["tymeline_id"]
    hand_a = adapter.structured_handover(sid_a, full_handover(
      in_progress=[{"task_id": task_id, "status": "started"}],
      outstanding=[marker], next_agent_instructions=instructions))
    check(hand_a.status_code in (200, 201),
       f"A handover -> {hand_a.status_code}: {_json(hand_a)}")
    ha = _json(hand_a).get("handover_id")
    # Agent B sees the transfer through briefing + resume data.
    view = adapter.resume_view(key=cfg["agent_b_key"])
    check(view["latest_handover_id"] == ha,
       f"B resume latest handover is not A's: {view}")
    check(marker in view["outstanding"],
       f"B resume lacks A's outstanding item: {view}")
    check(view["next_agent_instructions"] == instructions,
       f"B resume lacks A's instructions: {view}")
    check(view["partial_warning"] is False,
       "B resume flags a clean handover as partial")
    continuity = (view["briefing"].get("continuity") or {})
    latest = continuity.get("latest_handover") or {}
    check(latest.get("id") == ha and marker in (latest.get("outstanding") or []),
       f"B briefing continuity lacks A's handover: {latest}")
    # B completes the work and hands back; the chain links to A.
    sid_b = open_session(key=cfg["agent_b_key"])
    done = adapter.write("C25 transfer completed", session_id=sid_b,
               key=cfg["agent_b_key"], agent_id=cfg["agent_b_id"])
    check(done.status_code in (200, 201), "C25 B write failed")
    hand_b = adapter.structured_handover(sid_b, full_handover(
      completed=[task_id, done.json()["tymeline_id"]],
      outstanding=[f"{marker} done; ship the notes"],
      next_agent_instructions="Ship the C25 notes."),
      key=cfg["agent_b_key"])
    check(hand_b.status_code in (200, 201),
       f"B handover -> {hand_b.status_code}: {_json(hand_b)}")
    check(_json(hand_b).get("continues") == [ha],
       f"B handover does not continue A's: {_json(hand_b)}")
    view_a = adapter.resume_view()
    check(view_a["latest_handover_id"] == _json(hand_b).get("handover_id"),
       "A's next resume does not see B's handover as latest")
    check(task_id in (_json(adapter.latest_handover()).get("completed") or []),
       "latest handover does not record the transferred task complete")

  scenario("C01", "auth: missing/forged key -> 401 + error model", c01)
  scenario("C02", "scope: read-only key cannot write", c02)
  scenario("C03", "binding: agent_id must match key principal", c03)
  scenario("C04", "write/recall round-trip with checksum + provenance", c04)
  scenario("C05", "idempotency: duplicate key -> one record", c05)
  scenario("C06", "search returns provenance", c06)
  scenario("C07", "approval gate: agent cannot approve, human can", c07)
  scenario("C08", "handover continuity across agents", c08)
  scenario("C09", "briefing shape", c09)
  scenario("C10", "verify reports ok", c10)
  scenario("C11", "validation error model (422)", c11)
  scenario("C12", "timeline cursor pagination", c12)
  scenario("C14", "SDK redaction: secrets never persist", c14, sdk_only=True)
  scenario("C15", "SDK offline spool replay (exactly once)", c15, sdk_only=True)
  scenario("C16", "scope matrix: promote human-only; promote-propose "
          "local default vs hosted explicit", c16)
  scenario("C17", "key rotation: old key works in grace, 401 after", c17)
  scenario("C18", "revocation immediacy: revoked key 401 within 1s "
          "(REST + MCP HTTP)", c18)
  scenario("C19", "per-project scopes: project A key cannot touch "
          "project B", c19)
  scenario("C20", "OAuth PKCE flow: wrong verifier rejected, refresh "
          "rotation + reuse revokes family", c20)
  scenario("C21", "OAuth promote: human token approves, agent key cannot",
       c21)
  scenario("C22", "session issuance: create, write, end; disabled agent "
          "refused", c22)
  scenario("C23", "structured handover: 422 field lists, idempotent "
          "repeat, chain continues", c23)
  scenario("C24", "orphan partial handover: sweep closes stale session, "
          "briefing flags partial, late write corrects", c24)
  scenario("C25", "continuity briefing: A→B outstanding transfer via "
          "briefing + resume, chain links back", c25)

  # context/briefing scenarios (conformance/context_scenarios.py).
  from context_scenarios import register_context_scenarios
  helpers = SimpleNamespace(cfg=cfg, adapter=adapter, http=raw.http,
               check=check, jreq=jreq, json=_json,
               TOKEN=TOKEN, SECTIONS=SECTIONS,
               SkipScenario=SkipScenario)
  register_context_scenarios(scenario, helpers)

  # graph scenarios (conformance/graph_scenarios.py).
  from graph_scenarios import register_graph_scenarios
  register_graph_scenarios(scenario, adapter, cfg, helpers)

  # embedding scenarios (conformance/embedding_scenarios.py).
  from embedding_scenarios import register_embedding_scenarios
  register_embedding_scenarios(scenario, helpers)

  # webhook scenarios (conformance/webhook_scenarios.py).
  from webhook_scenarios import register_webhook_scenarios
  register_webhook_scenarios(scenario, helpers)
  return out


def rate_limit_scenario(cfg):
  """C13 runs against a dedicated low-limit server (spawn mode only)."""
  http = httpx.Client(base_url=cfg["rate_base_url"], timeout=10, trust_env=False)
  statuses, saw_headers = [], False
  # scope-tiered limits multiply the base limit (up to 4x for the
  # promote tier), so probe well past the highest tier of the base-5
  # rate server rather than assuming the base limit applies raw.
  for _ in range(40):
    resp = http.get("/v1/search", headers={"X-API-Key": cfg["agent_key"]},
            params={"q": "x"})
    statuses.append(resp.status_code)
    if "ratelimit-limit" in {k.lower() for k in resp.headers}:
      saw_headers = True
    if resp.status_code == 429:
      check(error_shape(resp), "429 body lacks error model")
      break
  check(429 in statuses, f"no 429 within 40 requests: {statuses}")
  check(saw_headers, "RateLimit-* headers missing")
  return Result("C13", "rate limiting: 429 + RateLimit headers + error model",
         "pass")


# ---------------------------------------------------------------------------
# Server provisioning (spawn mode)
# ---------------------------------------------------------------------------

def provision(tmp):
  from tymeline.vault import Vault
  vault = Vault.init(Path(tmp) / "vault")
  vault.create_project("conformance")
  vault.create_project("conformance-b")
  cfg = {"project": "conformance", "project_b": "conformance-b",
      "agent_id": "conf-agent", "agent_b_id": "conf-agent-b",
      "readonly_id": "conf-readonly", "human_id": "conf-human",
      "spawn_mode": True, "oauth": None, "oauth_error": None,
      "hosted_base_url": None, "hosted_error": None,
      "mcp_base_url": None, "mcp_error": None,
      "vault_path": str(Path(tmp) / "vault")}
  cfg["agent_key"] = vault.register_agent("conf-agent", scopes=("read", "write"))
  cfg["agent_b_key"] = vault.register_agent("conf-agent-b", scopes=("read", "write"))
  cfg["readonly_key"] = vault.register_agent("conf-readonly", scopes=("read",))
  cfg["human_key"] = vault.register_agent("conf-human", kind="human",
                      scopes=("read", "write", "promote"))
  # Short webhook retry backoff so C35 can observe retries
  # end to end in spawn mode (the server reads this at startup).
  _cfg_path = Path(tmp) / "vault" / "tymeline.yaml"
  _cfg_path.write_text(
    _cfg_path.read_text(encoding="utf-8")
    + "\nwebhooks:\n retry_delays_seconds: [0.3, 0.6, 1.2, 2.4, 4.8]\n"
     " jitter: 0\n", encoding="utf-8")
  vault._refresh_manifest_entry("tymeline.yaml")
  # OAuth provisioning goes through the Vault API (the contract's
  # provisioning surface); per-scenario agents/keys use REST instead.
  oauth = {"client_id": "conformance-client",
       "redirect_uri": "http://127.0.0.1/callback",
       "username": "conf-founder",
       "password": "conformance-password-123"}
  try:
    try:
      vault.create_oauth_client(oauth["client_id"],
                   [oauth["redirect_uri"]])
    except TypeError:
      vault.create_oauth_client(oauth["client_id"],
                   oauth["redirect_uri"])
    vault.create_human_user(oauth["username"], oauth["password"],
                cfg["human_id"])
    cfg["oauth"] = oauth
  except Exception as exc: # noqa: BLE001 - surfaced as a scenario failure
    cfg["oauth_error"] = f"{type(exc).__name__}: {exc}"
  # Hosted vault variant for the promote-propose explicit-grant checks.
  hosted_path = None
  try:
    hosted = Vault.init(Path(tmp) / "vault-hosted", hosted=True)
    hosted.create_project("conformance")
    hosted.create_project("conformance-b")
    cfg["hosted_human_key"] = hosted.register_agent(
      "conf-hosted-human", kind="human",
      scopes=("read", "write", "promote"))
    hosted_path = Path(tmp) / "vault-hosted"
  except Exception as exc: # noqa: BLE001 - surfaced as a scenario failure
    cfg["hosted_error"] = f"{type(exc).__name__}: {exc}"
  return Path(tmp) / "vault", hosted_path, cfg


def spawn_server(vault_path, rate_limit=300):
  port = free_port()
  env = dict(os.environ, PYTHONPATH=str(SERVER_ROOT))
  err_file = tempfile.NamedTemporaryFile(
    mode="w+b", prefix="conformance-server-", suffix=".log", delete=False)
  proc = subprocess.Popen(
    [sys.executable, "-c",
     "from tymeline.cli import main; main()",
     "serve", str(vault_path), "--port", str(port),
     "--rate-limit", str(rate_limit)],
    cwd=str(SERVER_ROOT), env=env, stdout=subprocess.DEVNULL,
    stderr=err_file)
  base = f"http://127.0.0.1:{port}"
  deadline = time.time() + 20
  while time.time() < deadline:
    try:
      if httpx.get(f"{base}/v1/health", timeout=2, trust_env=False).status_code == 200:
        return proc, base
    except httpx.TransportError:
      time.sleep(0.2)
  proc.kill()
  err_file.seek(0)
  tail = err_file.read().decode("utf-8", "replace")[-2000:]
  raise RuntimeError(f"conformance server did not start; stderr tail:\n{tail}")


def spawn_mcp_server(vault_path):
  """MCP streamable-HTTP server on the main vault, for the C18/C20
  credential probes. Read-only probes only: the auth wrapper answers
  before any tool runs, so no second writer touches the vault."""
  port = free_port()
  env = dict(os.environ, PYTHONPATH=str(SERVER_ROOT))
  proc = subprocess.Popen(
    [sys.executable, "-c",
     "from tymeline.cli import main; main()",
     "mcp", str(vault_path), "--transport", "http",
     "--port", str(port)],
    cwd=str(SERVER_ROOT), env=env, stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL)
  base = f"http://127.0.0.1:{port}"
  deadline = time.time() + 20
  while time.time() < deadline:
    try:
      resp = httpx.post(
        f"{base}/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list",
           "params": {}},
        headers={"Accept": "application/json, text/event-stream"},
        timeout=2, trust_env=False)
      if resp.status_code in (200, 400, 401, 406):
        return proc, base
    except httpx.TransportError:
      time.sleep(0.2)
  proc.kill()
  raise RuntimeError("MCP HTTP server did not start")


def run_typescript_adapter(cfg):
  script = HERE / "adapters" / "typescript_adapter.mjs"
  sdk = HERE.parent / "node_modules" / "@tymeline" / "sdk"
  if not sdk.exists():
    return [Result("TS", "typescript adapter", "skipped",
            "@tymeline/sdk not installed (run: npm install @tymeline/sdk)")]
  cfg_file = Path(tempfile.mkdtemp(prefix="tymeline-conf-ts-")) / "cfg.json"
  cfg_file.write_text(json.dumps(cfg))
  proc = subprocess.run(["node", str(script), str(cfg_file)],
             capture_output=True, text=True, timeout=180)
  if proc.returncode != 0:
    return [Result("TS", "typescript adapter", "fail",
            proc.stderr.strip()[-500:])]
  return [Result(r["id"], r["name"], r["status"], r.get("detail", ""))
      for r in json.loads(proc.stdout)]


def main(argv=None):
  parser = argparse.ArgumentParser(prog="run_conformance")
  parser.add_argument("--adapters", default="raw,python,typescript")
  parser.add_argument("--out", default=str(HERE / "conformance-report.json"))
  parser.add_argument("--base-url", default=None)
  parser.add_argument("--agent-key", default=None)
  parser.add_argument("--agent-b-key", default=None)
  parser.add_argument("--human-key", default=None)
  parser.add_argument("--readonly-key", default=None)
  parser.add_argument("--project", default="conformance")
  parser.add_argument("--server-checkout", default=None,
            help="path to a Tymeline server checkout; enables spawn mode")
  args = parser.parse_args(argv)
  if not args.base_url and not args.server_checkout:
    parser.error("give --base-url for a running server (primary path), "
           "or --server-checkout /path/to/server for spawn mode")
  if args.server_checkout:
    global SERVER_ROOT
    SERVER_ROOT = Path(args.server_checkout).resolve()
    if not (SERVER_ROOT / "tymeline" / "vault.py").exists():
      parser.error(f"--server-checkout {SERVER_ROOT} does not look like "
             "a Tymeline server checkout (no tymeline/vault.py)")
    sys.path.insert(0, str(SERVER_ROOT))

  procs = []
  tmp = tempfile.mkdtemp(prefix="tymeline-conformance-")
  if args.base_url:
    cfg = {"base_url": args.base_url, "project": args.project,
        "project_b": "conformance-b",
        "agent_id": "conf-agent", "agent_b_id": "conf-agent-b",
        "readonly_id": "conf-readonly", "human_id": "conf-human",
        "agent_key": args.agent_key,
        "agent_b_key": args.agent_b_key, "human_key": args.human_key,
        "readonly_key": args.readonly_key, "spawn_mode": False,
        "oauth": None, "oauth_error": None, "hosted_base_url": None,
        "hosted_error": None, "mcp_base_url": None, "mcp_error": None,
        "vault_path": None}
  else:
    vault_path, hosted_path, cfg = provision(tmp)
    proc, cfg["base_url"] = spawn_server(vault_path)
    procs.append(proc)
    if hosted_path is not None:
      proc_h, cfg["hosted_base_url"] = spawn_server(hosted_path)
      procs.append(proc_h)
    try:
      proc_m, cfg["mcp_base_url"] = spawn_mcp_server(vault_path)
      procs.append(proc_m)
    except RuntimeError as exc:
      cfg["mcp_error"] = str(exc)
    # The rate-limit server gets its own vault copy so two server
    # processes never write one vault concurrently.
    import shutil
    rate_vault = Path(tmp) / "vault-rate"
    shutil.copytree(vault_path, rate_vault)
    proc2, cfg["rate_base_url"] = spawn_server(rate_vault, rate_limit=5)
    procs.append(proc2)

  adapters = [a.strip() for a in args.adapters.split(",") if a.strip()]
  from datetime import datetime, timezone
  report = {"suite": "tymeline-conformance", "version": "0.4.0",
       "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "mode": "base-url" if args.base_url else "spawn",
       "certification": "none — passing confers no certification mark ",
       "adapters": {}}
  failed = 0
  try:
    for name in adapters:
      if name == "typescript":
        results = run_typescript_adapter(cfg)
      else:
        adapter = RawAdapter(cfg) if name == "raw" else PythonSdkAdapter(cfg)
        results = run_scenarios(adapter, cfg)
        if cfg.get("rate_base_url"):
          try:
            results.append(rate_limit_scenario(cfg))
          except AssertionError as exc:
            results.append(Result("C13", "rate limiting", "fail", str(exc)))
        else:
          results.append(Result("C13", "rate limiting", "skipped",
                     "needs spawn mode"))
      report["adapters"][name] = [r.as_dict() for r in results]
      for r in results:
        mark = {"pass": "PASS", "fail": "FAIL", "skipped": "SKIP"}[r.status]
        print(f"[{name}] {mark} {r.id} {r.name}"
           + (f" — {r.detail}" if r.detail and r.status != "pass" else ""))
        if r.status == "fail":
          failed += 1
  finally:
    for proc in procs:
      proc.terminate()
      try:
        proc.wait(timeout=5)
      except subprocess.TimeoutExpired:
        proc.kill()

  Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
  total = sum(len(v) for v in report["adapters"].values())
  passed = sum(1 for v in report["adapters"].values() for r in v
         if r["status"] == "pass")
  print(f"\nConformance: {passed}/{total} passed, {failed} failed. "
     f"Report: {args.out}")
  print("Note: passing confers no 'Tymeline-compatible' certification mark .")
  return 1 if failed else 0


if __name__ == "__main__":
  # Scenario names/details contain characters outside cp1252 (e.g.
  # "→"); a Windows console would crash the report print. Force
  # UTF-8 output with replacement so reporting never fails the run.
  for _stream in (sys.stdout, sys.stderr):
    try:
      _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
      pass
  sys.exit(main())
