"""graph conformance scenarios C29-C31.

Black-box scenarios over the graph REST API, in the same style as
``run_conformance.py``: each function takes ``(adapter, cfg, H)`` and
raises AssertionError on failure.

Helper interface (H): the coordinator passes a helpers object/module
providing at least ``check(cond, detail)`` (raise AssertionError when
false), mirroring ``run_conformance.check``. Optional members used when
present: ``SkipScenario`` (exception class for "cannot run here") and
``jreq(http, method, path, key=..., body=..., params=...)``. When H
lacks them, local fallbacks apply. HTTP access uses
``adapter.raw.http`` (Python SDK adapter), ``adapter.http`` (raw
adapter), or a fresh client on ``cfg["base_url"]``.

cfg keys used (as provisioned by run_conformance): ``base_url``,
``project``, ``agent_id``, ``agent_key``, ``human_key``,
``readonly_key``.

Scenarios are rerun-safe on a shared vault: tags, wikilink slugs and
titles carry a per-invocation token, and assertions are scoped to the
seeded record ids. They skip cleanly when the server has no graph
routes (404 "Not Found" from an unregistered path).

- C29: neighbours/path/provenance on the spec section 9 worked example
 (explicit edges with file+line provenance, wikilink reference node,
 stub node for a missing depends_on target, surfaced similar_to).
- C30: rebuild-equivalence at API level — importance and neighbours
 are byte-stable across repeated calls, provenance is present on
 every edge, and a new record appears after lazy sync.
- C31: inferred-edge promotion gate — a >= 0.75 inferred edge
 is surfaced but never auto-promoted; propose -> agent approve 403 ->
 human approve -> frontmatter gains the relationship; a below-0.75
 edge is hidden by default and cannot be proposed.
"""
import uuid

import httpx

SECTIONS = {"Action": "Conformance action.", "Reason": "Conformance.",
      "Execution": "Ran the scenario.", "Outcome": "Recorded.",
      "Decisions": "None", "Outstanding actions": "None",
      "Next agent instructions": "Continue."}

ROT = {"Action": "Rotated the session signing key and verified health "
         "checks passed across all payment services.",
    "Reason": "Scheduled rotation of signing keys reduces blast radius "
         "if a key leaks.",
    "Execution": "Generated a new signing key, deployed it to the "
          "payments api, restarted workers, and confirmed token "
          "verification succeeded.",
    "Outcome": "Key rotation completed; health checks passed; no "
         "failed token verifications observed.",
    "Decisions": "Keep the ninety day rotation cadence for signing keys.",
    "Outstanding actions": "None",
    "Next agent instructions": "Repeat rotation on schedule."}


class _Skip(Exception):
  pass


def _skip_type(H):
  return getattr(H, "SkipScenario", None) or _Skip


def _check(H, cond, detail):
  check = getattr(H, "check", None)
  if check is not None:
    check(cond, detail)
  elif not cond:
    raise AssertionError(detail)


def _http(adapter, cfg):
  raw = getattr(adapter, "raw", None)
  if raw is not None and getattr(raw, "http", None) is not None:
    return raw.http
  if getattr(adapter, "http", None) is not None:
    return adapter.http
  return httpx.Client(base_url=cfg["base_url"], timeout=10, trust_env=False)


def _req(H, http, method, path, key=None, body=None, params=None, headers=None):
  jreq = getattr(H, "jreq", None)
  if jreq is not None and headers is None:
    return jreq(http, method, path, key=key, body=body, params=params)
  h = {}
  if key:
    h["X-API-Key"] = key
  if headers:
    h.update(headers)
  return http.request(method, path, json=body, headers=h, params=params)


def _json(resp):
  try:
    return resp.json()
  except Exception:
    return {}


def _graph_guard(H, resp, what):
  """Skip when the server has no graph routes at all (an unregistered
  path 404s with FastAPI's default {"detail": "Not Found"} body)."""
  body = _json(resp)
  if resp.status_code == 404 and (
      body.get("message") == "Not Found"
      or body.get("detail") == "Not Found"):
    raise _skip_type(H)(f"graph routes not available ({what})")


def _write(H, http, cfg, title, sections=None, type_="timeline_event",
      relationships=None, tags=None, timestamp=None, status="completed"):
  body = {"project_id": cfg["project"], "agent_id": cfg["agent_id"],
      "title": title, "sections": sections or SECTIONS,
      "type": type_, "status": status, "sensitivity": "normal",
      "relationships": relationships or {}, "tags": tags or [],
      "timestamp": timestamp}
  resp = _req(H, http, "POST", "/v1/events", key=cfg["agent_key"], body=body,
        headers={"Idempotency-Key": uuid.uuid4().hex})
  _check(H, resp.status_code in (200, 201),
      f"write '{title}' -> {resp.status_code}: {_json(resp)}")
  return resp.json()["tymeline_id"]


def _sections(action, reason, execution, outcome):
  return {"Action": action, "Reason": reason, "Execution": execution,
      "Outcome": outcome, "Decisions": "None",
      "Outstanding actions": "None", "Next agent instructions": "None"}


def _fake_tym():
  return "TYM-" + uuid.uuid4().hex[:26].upper()


def _neighbours(H, http, cfg, node_id, key=None, **params):
  resp = _req(H, http, "GET", f"/v1/graph/neighbours/{node_id}",
        key=key or cfg["agent_key"], params=params or None)
  _graph_guard(H, resp, "neighbours")
  _check(H, resp.status_code == 200,
      f"neighbours {node_id} -> {resp.status_code}: {_json(resp)}")
  return resp.json()


def _edge_between(body, a, b, edge_type=None):
  for edge in body.get("edges", []):
    if {edge["source_id"], edge["target_id"]} == {a, b} and (
        edge_type is None or edge["type"] == edge_type):
      return edge
  return None


def _seed_worked_example(H, http, cfg, token):
  ids = {}
  ids["D0"] = _write(
    H, http, cfg, f"Use static signing keys {token}",
    _sections("Adopt one long-lived static credential shared by every "
         "service.", "Simplicity of a single shared secret.",
         "Provisioned the static credential in the configuration "
         "vault.", "Static credential in force."),
    type_="decision", timestamp="2026-11-01T09:00:00Z")
  ids["D1"] = _write(
    H, http, cfg, f"Use rotating signing keys {token}",
    _sections("Policy: rotate credentials every ninety days with "
         "overlap windows.",
         "Bounded lifetime limits exposure after leaks.",
         "Drafted the rotation policy and overlap procedure "
         "document.", "Policy approved by the security review board."),
    type_="decision", timestamp="2026-11-05T09:00:00Z",
    relationships={"supersedes": [ids["D0"]]})
  ids["FAKE"] = _fake_tym()
  ids["T1"] = _write(
    H, http, cfg, f"Rotate session signing key {token}",
    _sections("Task checklist: schedule downtime window, notify "
         "merchants, prepare rollback plan.",
         "Implements the rotation policy decision.",
         "Booked the maintenance window and drafted merchant "
         "notifications.", "Task started; awaiting the dependency."),
    type_="task", status="started", timestamp="2026-11-06T09:00:00Z",
    relationships={"implements": [ids["D1"]], "depends_on": [ids["FAKE"]]})
  ids["EOLD"] = _write(H, http, cfg, f"Key rotated {token}", dict(ROT),
             timestamp="2026-11-10T09:00:00Z")
  e1_secs = dict(ROT)
  e1_secs["Execution"] = ROT["Execution"] + \
    f" Runbook: [[secrets-rotation-{token}]]"
  ids["E1"] = _write(H, http, cfg, f"Key rotated {token}", e1_secs,
            timestamp="2026-12-01T09:00:00Z",
            relationships={"references": [ids["T1"]]})
  ids["ISO"] = _write(
    H, http, cfg, f"Database backup verified {token}",
    _sections("Restored the nightly database backup into an isolated "
         "sandbox cluster.",
         "Quarterly restore drills prove backups work.",
         "Replayed write-ahead logs and ran checksum comparisons "
         "on restored tables.",
         "Restore drill passed with zero mismatches."),
    timestamp="2026-11-15T09:00:00Z")
  return ids


# -- scenarios -----------------------------------------------------------------

def _embeddings_real(H, http):
  """True when the server has a working real embedding provider.
  Inferred similar_to edges are embedding-derived; without a real
  provider (missing extra/model, hashing double, degraded) those
  assertions cannot hold and are skipped, mirroring C32."""
  resp = _req(H, http, "GET", "/v1/health")
  if resp.status_code != 200:
    return False
  status = resp.json().get("embeddings") or {}
  active = status.get("active_model") or ""
  return bool(status.get("enabled")) and not status.get("degraded") \
    and bool(active) and not active.startswith("tymeline-hash-embed")


def c29(adapter, cfg, H):
  http = _http(adapter, cfg)
  token = uuid.uuid4().hex[:8]
  ids = _seed_worked_example(H, http, cfg, token)
  real_embeddings = _embeddings_real(H, http)
  nb = _neighbours(H, http, cfg, ids["E1"])
  node_ids = {n["node_id"] for n in nb["nodes"]}
  _check(H, ids["T1"] in node_ids, "neighbours(E1) lacks T1")
  if real_embeddings:
    _check(H, ids["EOLD"] in node_ids,
        "neighbours(E1) lacks older rotation event")
  ref_id = f"ref:secrets-rotation-{token}"
  _check(H, ref_id in node_ids, "neighbours(E1) lacks wikilink reference node")
  ref_edge = _edge_between(nb, ids["E1"], ids["T1"], "references")
  _check(H, ref_edge is not None, "missing E1 references T1 edge")
  _check(H, ref_edge["explicit"] is True, "references edge not explicit")
  _check(H, (ref_edge.get("source_path") or "").endswith(".md"),
      "references edge lacks source_path provenance")
  _check(H, isinstance(ref_edge.get("source_line"), int)
      and ref_edge["source_line"] >= 1,
      "references edge lacks source_line provenance")
  _check(H, ref_edge.get("source_field") == "relationships.references",
      "references edge source_field wrong")
  link = _edge_between(nb, ids["E1"], ref_id, "links_to")
  _check(H, link is not None and link["source_line"] >= 1,
      "links_to edge missing or lacks line provenance")
  if real_embeddings:
    sim = _edge_between(nb, ids["E1"], ids["EOLD"], "similar_to")
    _check(H, sim is not None, "similar_to inferred edge not surfaced")
    _check(H, sim["explicit"] is False and sim["confidence"] >= 0.75,
        f"similar_to edge wrong: {sim}")
  t1_nb = _neighbours(H, http, cfg, ids["T1"])
  stub = next((n for n in t1_nb["nodes"] if n["node_id"] == ids["FAKE"]), None)
  _check(H, stub is not None and stub.get("missing") is True,
      "missing depends_on target has no stub node")
  dep = _edge_between(t1_nb, ids["T1"], ids["FAKE"], "depends_on")
  _check(H, dep is not None and dep["explicit"] is True,
      "depends_on edge to stub missing")
  # Path: explicit-only route D0 -> D1 -> T1 -> E1 has length 3.
  resp = _req(H, http, "GET", "/v1/graph/path", key=cfg["agent_key"],
        params={"from": ids["D0"], "to": ids["E1"],
            "edge_types": "supersedes,implements,references"})
  _check(H, resp.status_code == 200, f"path -> {resp.status_code}")
  body = resp.json()
  _check(H, body.get("found") is True and body.get("length") == 3,
      f"explicit path wrong: {body}")
  resp = _req(H, http, "GET", "/v1/graph/path", key=cfg["agent_key"],
        params={"from": ids["D0"], "to": ids["ISO"]})
  _check(H, resp.json().get("found") is False,
      "path to isolated record must be an explicit no-path result")


def c30(adapter, cfg, H):
  http = _http(adapter, cfg)
  token = uuid.uuid4().hex[:8]
  ids = _seed_worked_example(H, http, cfg, token)

  def importance():
    resp = _req(H, http, "GET", "/v1/graph/importance",
          key=cfg["agent_key"], params={"project_id": cfg["project"]})
    _graph_guard(H, resp, "importance")
    _check(H, resp.status_code == 200,
        f"importance -> {resp.status_code}: {_json(resp)}")
    return resp.json()

  first, second = importance(), importance()
  _check(H, first["results"] == second["results"],
      "importance results differ across repeated calls")
  _check(H, first.get("manifest_sha256") == second.get("manifest_sha256"),
      "importance manifest hash unstable")
  nb1 = _neighbours(H, http, cfg, ids["E1"], depth=2)
  nb2 = _neighbours(H, http, cfg, ids["E1"], depth=2)
  _check(H, nb1 == nb2, "neighbours differ across repeated calls")
  _check(H, all(e.get("source_path") for e in nb1["edges"]),
      "an edge lacks source_path provenance")
  # Lazy sync: a new record appears without any rebuild call.
  e2 = _write(H, http, cfg, f"Follow-up verification {token}",
        _sections("Re-ran token verification after the rotation "
             "window closed.",
             "Confirm no straggler services reject new tokens.",
             "Probed every service endpoint with fresh tokens.",
             "All endpoints accept the rotated key."),
        timestamp="2026-12-02T09:00:00Z",
        relationships={"references": [ids["E1"]]})
  nb3 = _neighbours(H, http, cfg, ids["E1"], depth=1)
  _check(H, e2 in {n["node_id"] for n in nb3["nodes"]},
      "new record missing after lazy sync")
  _check(H, nb3["manifest_sha256"] != nb1["manifest_sha256"],
      "manifest hash did not move after a write")
  resp = _req(H, http, "GET", "/v1/graph/subgraph", key=cfg["agent_key"],
        params={"project_id": cfg["project"], "limit": 2})
  _check(H, resp.status_code == 200, f"subgraph -> {resp.status_code}")
  _check(H, resp.json().get("form") == "supernodes",
      "subgraph over the node cap must use supernode form")


def c31(adapter, cfg, H):
  http = _http(adapter, cfg)
  token = uuid.uuid4().hex[:8]
  shared4 = [f"g31-{token}-a", f"g31-{token}-b", f"g31-{token}-c",
        f"g31-{token}-d"]
  a = _write(H, http, cfg, f"Cache warmup {token}",
        _sections("Warmed the product catalogue cache after the "
             "morning deploy.",
             "Cold caches caused slow first requests.",
             "Preloaded hot catalogue entries into redis "
             "memory shards.", "Warmup finished; latency normalised."),
        timestamp="2026-11-20T09:00:00Z", tags=shared4)
  b = _write(H, http, cfg, f"CDN purge {token}",
        _sections("Purged stale marketing banners from the content "
             "delivery network edges.",
             "Campaign pages showed outdated pricing.",
             "Issued purge requests for banner assets in every "
             "region.", "Banners refreshed worldwide."),
        timestamp="2026-11-21T09:00:00Z", tags=shared4)
  shared2 = [f"g31-{token}-x", f"g31-{token}-y"]
  c = _write(H, http, cfg, f"Audit export {token}",
        _sections("Exported the quarterly audit trail to the "
             "compliance archive bucket.",
             "Auditors requested machine-readable exports.",
             "Generated signed export bundles with checksums.",
             "Export delivered to auditors."),
        timestamp="2026-11-22T09:00:00Z", tags=shared2)
  d = _write(H, http, cfg, f"Invoice reconciliation {token}",
        _sections("Reconciled supplier invoices against purchase "
             "orders for October.",
             "Finance flagged unmatched invoice totals.",
             "Matched invoice lines to receipts and flagged two "
             "discrepancies.",
             "Reconciliation complete; discrepancies logged."),
        timestamp="2026-11-23T09:00:00Z", tags=shared2)

  nb_a = _neighbours(H, http, cfg, a)
  edge = _edge_between(nb_a, a, b, "related_to")
  _check(H, edge is not None, "related_to (0.8) edge not surfaced")
  _check(H, edge["explicit"] is False and edge["confidence"] >= 0.75,
      f"related_to edge wrong: {edge}")
  nb_c = _neighbours(H, http, cfg, c)
  _check(H, _edge_between(nb_c, c, d, "related_to") is None,
      "below-threshold (0.6) edge surfaced by default")
  # The below-threshold flag is admin-only (hardening):
  # probe it with the human key, and assert agents are refused.
  resp = _req(H, http, "GET", f"/v1/graph/neighbours/{c}",
        key=cfg["agent_key"],
        params={"include_below_threshold": "true"})
  _check(H, resp.status_code == 403,
      f"agent below-threshold probe -> {resp.status_code}, expected 403")
  nb_c_flag = _neighbours(H, http, cfg, c, key=cfg["human_key"],
              include_below_threshold="true")
  low = _edge_between(nb_c_flag, c, d, "related_to")
  _check(H, low is not None and low["confidence"] < 0.75,
      "below-threshold edge missing under the admin flag")

  def recall(tid):
    resp = _req(H, http, "GET", f"/v1/events/{tid}", key=cfg["agent_key"])
    _check(H, resp.status_code == 200, f"recall -> {resp.status_code}")
    return resp.json()

  source, target = edge["source_id"], edge["target_id"]
  _check(H, target not in recall(source)["frontmatter"].get(
    "relationships", {}).get("references", []),
    "inferred edge auto-promoted into Markdown")
  # Below-threshold edges cannot be proposed; read-only keys cannot propose.
  resp = _req(H, http, "POST",
        f"/v1/graph/edges/inferred/{low['edge_id']}/propose",
        key=cfg["agent_key"], body={"reason": "conformance"})
  _check(H, resp.status_code == 422,
      f"below-threshold propose -> {resp.status_code}, expected 422")
  resp = _req(H, http, "POST",
        f"/v1/graph/edges/inferred/{edge['edge_id']}/propose",
        key=cfg["readonly_key"], body={"reason": "conformance"})
  _check(H, resp.status_code == 403,
      f"read-only propose -> {resp.status_code}, expected 403")
  resp = _req(H, http, "POST",
        f"/v1/graph/edges/inferred/{edge['edge_id']}/propose",
        key=cfg["agent_key"], body={"reason": "conformance c31"})
  _check(H, resp.status_code == 201,
      f"propose -> {resp.status_code}: {_json(resp)}")
  approval_id = resp.json().get("id") or resp.json().get("approval_id")
  _check(H, approval_id, f"proposal lacks approval id: {_json(resp)}")
  _check(H, target not in recall(source)["frontmatter"].get(
    "relationships", {}).get("references", []),
    "proposal alone changed Markdown")
  resp = _req(H, http, "POST", f"/v1/graph/approvals/{approval_id}/approve",
        key=cfg["agent_key"], body={"reason": "agent attempt"})
  _check(H, resp.status_code == 403,
      f"agent approve -> {resp.status_code}, expected 403")
  resp = _req(H, http, "POST", f"/v1/graph/approvals/{approval_id}/approve",
        key=cfg["human_key"], body={"reason": "reviewed"})
  _check(H, resp.status_code == 200,
      f"human approve -> {resp.status_code}: {_json(resp)}")
  _check(H, resp.json().get("status") == "approved",
      f"approval not approved: {_json(resp)}")
  _check(H, target in recall(source)["frontmatter"].get(
    "relationships", {}).get("references", []),
    "approved relationship missing from frontmatter")
  nb_after = _neighbours(H, http, cfg, source)
  explicit = _edge_between(nb_after, source, target, "references")
  _check(H, explicit is not None and explicit["explicit"] is True,
      "explicit edge missing after approval")


GRAPH_SCENARIOS = [
  ("C29", "graph neighbours/path/provenance on the worked example", c29),
  ("C30", "graph query stability + lazy sync", c30),
  ("C31", "inferred-edge promotion gate: 0.75 surfacing, no auto-promote, "
      "human approval writes Markdown", c31),
]


def register_graph_scenarios(scenario, adapter, cfg, H):
  """Register C29-C31 with run_conformance's ``scenario`` helper."""
  for cid, name, fn in GRAPH_SCENARIOS:
    scenario(cid, name, lambda fn=fn: fn(adapter, cfg, H))
