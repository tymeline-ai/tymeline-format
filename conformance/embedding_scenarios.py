"""conformance scenarios C32-C33: real embeddings and hybrid
search.

C32 requires a real embedding provider on the server (the local
neural model by default). When the server reports the hashing test
double, embeddings disabled, or a degraded provider, C32 skips:
semantic paraphrase retrieval is not a property of the stub.
C33 checks the observable hybrid-search contract on any server:
mode validation, active-model reporting, score components, and
the context debug vector component.
"""
import uuid


def register_embedding_scenarios(scenario, H):
  cfg, http, check, jreq = H.cfg, H.http, H.check, H.jreq
  project = cfg["project"]
  adapter_name = getattr(getattr(H, "adapter", None), "name", "raw")

  def write(title, action, outcome="Recorded."):
    body = {"project_id": project, "agent_id": cfg["agent_id"],
        "title": title,
        "sections": dict(H.SECTIONS, Action=action, Outcome=outcome),
        "type": "timeline_event", "status": "completed",
        "sensitivity": "normal", "session_id": None,
        "tags": [], "relationships": {}}
    resp = jreq(http, "POST", "/v1/events", key=cfg["agent_key"],
          body=body,
          headers={"Idempotency-Key": uuid.uuid4().hex})
    check(resp.status_code in (200, 201),
       f"write '{title}' -> {resp.status_code}: {H.json(resp)}")
    return resp.json()["tymeline_id"]

  def search(params):
    return jreq(http, "GET", "/v1/search", key=cfg["agent_key"],
          params=params)

  def embeddings_status():
    resp = jreq(http, "GET", "/v1/health")
    check(resp.status_code == 200, f"health -> {resp.status_code}")
    return resp.json().get("embeddings") or {}

  # -- C32: semantic paraphrase retrieval -------------------------------

  def c32():
    status = embeddings_status()
    active = status.get("active_model") or ""
    if not status.get("enabled") or status.get("degraded") \
        or not active \
        or active.startswith("tymeline-hash-embed"):
      raise H.SkipScenario(
        "C32 needs a real embedding provider "
        f"(active_model={active!r}, degraded={status.get('degraded')})")
    marker = f"c32-{adapter_name}-{H.TOKEN}"
    target = write(
      f"C32 duplicate ledger entries {marker}",
      "Gateway notifications arrived again after timeouts, "
      "producing duplicate ledger entries for one purchase; "
      "the dedup window was widened.")
    write(f"C32 unrelated note {marker}",
       "The office plants were watered and the meeting room "
       "booking calendar was tidied for the week.")
    query = "buyers saw repeated debits for a single checkout"
    keyword = search({"q": query, "project_id": project})
    check(keyword.status_code == 200,
       f"keyword search -> {keyword.status_code}")
    keyword_ids = [r["tymeline_id"]
            for r in keyword.json().get("results", [])]
    check(target not in keyword_ids,
       "paraphrase target unexpectedly matched keyword search; "
       "the scenario no longer evidences semantic retrieval")
    hybrid = search({"q": query, "project_id": project,
             "mode": "hybrid"})
    check(hybrid.status_code == 200,
       f"hybrid search -> {hybrid.status_code}: {H.json(hybrid)}")
    payload = hybrid.json()
    hits = {r["tymeline_id"]: r for r in payload.get("results", [])}
    check(target in hits,
       f"hybrid search missed the paraphrase target: {payload}")
    components = hits[target].get("score_components") or {}
    check(components.get("vector", 0) >= 0.5,
       f"target vector component too low: {components}")
    check(payload["search"]["embedding_model"] == active,
       "hybrid search does not report the active model")

  # -- C33: hybrid contract + model reporting ---------------------------

  def c33():
    status = embeddings_status()
    for field in ("enabled", "provider", "active_model",
           "embedded_records", "missing_records", "degraded"):
      check(field in status, f"health embeddings lacks {field}")
    term = "hybprobe" + uuid.uuid4().hex[:8]
    tid = write(f"C33 hybrid record {term}",
          f"The {term} record anchors hybrid search.")
    hybrid = search({"q": term, "project_id": project,
             "mode": "hybrid"})
    check(hybrid.status_code == 200,
       f"hybrid search -> {hybrid.status_code}")
    payload = hybrid.json()
    check(payload["search"]["mode"] == "hybrid",
       f"search meta mode wrong: {payload['search']}")
    check(payload["search"].get("weights_version"),
       "hybrid search lacks weights_version")
    check(payload["search"].get("embedding_model")
       == status.get("active_model"),
       "hybrid search model disagrees with health")
    check(payload.get("next_cursor") is None,
       "hybrid search must not cursor-paginate")
    hits = {r["tymeline_id"]: r for r in payload.get("results", [])}
    check(tid in hits, f"hybrid search missed its record: {payload}")
    for field in ("full_text", "vector", "recency", "importance"):
      check(field in (hits[tid].get("score_components") or {}),
         f"score_components lacks {field}")
    bad_mode = search({"q": term, "mode": "semantic"})
    check(bad_mode.status_code == 422,
       f"invalid mode -> {bad_mode.status_code}, expected 422")
    bad_cursor = search({"q": term, "mode": "hybrid",
               "cursor": "not-a-cursor"})
    check(bad_cursor.status_code == 422,
       f"hybrid+cursor -> {bad_cursor.status_code}, expected 422")
    context = jreq(http, "POST", "/v1/context", key=cfg["agent_key"],
            body={"query": term, "project_id": project,
               "token_budget": 100000, "debug": True})
    check(context.status_code == 200,
       f"context -> {context.status_code}")
    body = context.json()
    check(body["embedding"]["model"] == status.get("active_model"),
       "context does not report the active embedding model")
    candidates = (body.get("debug") or {}).get("candidates") or []
    check(any("vector" in (c.get("components") or {})
         for c in candidates),
       "context debug candidates lack the vector component")

  scenario("C32", "embeddings: hybrid search finds a paraphrase "
          "keyword search misses (real provider)", c32)
  scenario("C33", "embeddings: hybrid contract, active-model "
          "reporting, vector component in debug", c33)
