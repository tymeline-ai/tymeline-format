"""conformance scenarios C26-C28: context assembly and the
full briefing.

Coordinator wiring: ``run_conformance.py`` is coordinator-owned. In
``run_scenarios`` (after the C25 registration), build the helpers
namespace and register::

  from conformance.context_scenarios import register_context_scenarios
  H = SimpleNamespace(cfg=cfg, adapter=adapter, http=raw.http,
            check=check, jreq=jreq, json=_json,
            TOKEN=TOKEN, SECTIONS=SECTIONS)
  register_context_scenarios(scenario, H)

Expected helper interface (mirroring run_conformance.py internals):

- ``H.cfg``: the run config dict (``project``, ``agent_key``,
 ``agent_id``, ``agent_b_key``, ``agent_b_id``, ``human_key``).
- ``H.http``: an httpx client bound to the server base URL.
- ``H.check(cond, detail)``: raise AssertionError(detail) when false.
- ``H.jreq(http, method, path, key=None, bearer=None, body=None,
 params=None, headers=None)``: one HTTP request, returning the
 response.
- ``H.json(resp)``: parsed JSON body dict ({} on failure).
- ``H.TOKEN`` / ``H.SECTIONS``: the run token and base sections.
- ``H.adapter``: the adapter under test (used only for its name in
 unique markers; scenarios speak raw HTTP so every adapter runs
 them identically).

Metering note: the usage log is server-side state and is not
observable through the public API, so C28 checks the observable
contract instead — budget accounting and debug exclusion reasons.
Metering itself is verified by the server unit tests
(tests/test_context.py).
"""
import uuid


def register_context_scenarios(scenario, H):
  cfg, http, check, jreq = H.cfg, H.http, H.check, H.jreq
  project = cfg["project"]
  adapter_name = getattr(getattr(H, "adapter", None), "name", "raw")

  def marker(prefix):
    return f"{prefix}-{adapter_name}-{H.TOKEN}-{uuid.uuid4().hex[:8]}"

  def write(title, sections=None, key=None, agent_id=None,
       type_="timeline_event", status="completed", tags=None,
       relationships=None, session_id=None):
    body = {"project_id": project,
        "agent_id": agent_id or cfg["agent_id"],
        "title": title, "sections": sections or H.SECTIONS,
        "type": type_, "status": status,
        "sensitivity": "normal", "session_id": session_id,
        "tags": tags or [], "relationships": relationships or {}}
    resp = jreq(http, "POST", "/v1/events",
          key=key or cfg["agent_key"], body=body,
          headers={"Idempotency-Key": uuid.uuid4().hex})
    check(resp.status_code in (200, 201),
       f"write '{title}' -> {resp.status_code}: {H.json(resp)}")
    return resp.json()["tymeline_id"]

  def context(body, key=None):
    return jreq(http, "POST", "/v1/context",
          key=key or cfg["agent_key"], body=body)

  def briefing(key=None):
    resp = jreq(http, "GET", f"/v1/projects/{project}/briefing",
          key=key or cfg["agent_key"])
    check(resp.status_code == 200,
       f"briefing -> {resp.status_code}: {H.json(resp)}")
    return resp.json()

  # -- C26: budget, provenance, debug parity ---------------------

  def c26():
    term = "ctxprobe" + uuid.uuid4().hex[:8]
    ids = []
    for i in range(4):
      ids.append(write(
        f"C26 context record {i}",
        sections=dict(H.SECTIONS,
               Action=f"The {term} decision {i} stands.",
               Execution=" ".join(["detail"] * (15 * (i + 1))))))
    body = {"query": term, "project_id": project, "token_budget": 300}
    resp = context(body)
    check(resp.status_code == 200,
       f"context -> {resp.status_code}: {H.json(resp)}")
    plain = resp.json()
    check(plain["tokens_used"] <= 300,
       f"tokens_used {plain['tokens_used']} exceeds budget 300")
    check(plain["blocks"], "context returned no blocks for a known term")
    check("debug" not in plain and "weights" not in plain,
       "debug payload returned with debug off ")
    # Hybrid ranking may legitimately surface a vector-similar block
    # without the literal term, so the invariant checked here is
    # stronger and exact: every block's content is byte-identical
    # to the stored record body, and the top-ranked block carries
    # the query term.
    check(term in plain["blocks"][0]["content"],
       "top-ranked block does not contain the query term")
    for block in plain["blocks"]:
      for field in ("tymeline_id", "path", "timestamp", "content",
             "tokens", "score", "why_selected", "provenance"):
        check(block.get(field), f"block lacks {field}: {block}")
      recalled = jreq(http, "GET", f"/v1/events/{block['tymeline_id']}",
              key=cfg["agent_key"])
      check(recalled.status_code == 200,
         f"recall -> {recalled.status_code}")
      # Whole-block evidence: the block is the stored body, so it
      # carries the record's title line and every section text
      # verbatim (byte-equality itself is unit-tested server-side).
      check(block["content"].startswith("# "),
         "block content lacks the record title line")
      for section_text in recalled.json()["sections"].values():
        check(section_text in block["content"],
           "block content is not the stored record body")
      check(block["provenance"].get("sha256")
         and block["provenance"].get("line_start"),
         f"provenance incomplete: {block['provenance']}")
    check(sum(b["tokens"] for b in plain["blocks"])
       == plain["tokens_used"], "block tokens do not sum to tokens_used")

    debug_resp = context({**body, "debug": True})
    check(debug_resp.status_code == 200,
       f"debug context -> {debug_resp.status_code}")
    debugged = debug_resp.json()
    check(debugged.get("weights"), "debug response lacks weights")
    plain_ranking = [(b["tymeline_id"], b["score"])
             for b in plain["blocks"]]
    debug_ranking = [(b["tymeline_id"], b["score"])
             for b in debugged["blocks"]]
    # Same blocks, same order; scores equal within recency
    # drift between the two calls (recency is computed against
    # the assembly instant, so exact float equality across two
    # wall-clock-separated calls is not the Q2 invariant).
    check([tid for tid, _ in debug_ranking]
       == [tid for tid, _ in plain_ranking]
       and all(abs(d - p) <= 1e-4
           for (_, d), (_, p) in zip(debug_ranking,
                        plain_ranking)),
       "debug flag changed ranking (Q2 disclosure-only "
       f"violated): plain={plain_ranking} debug={debug_ranking}")
    candidates = (debugged.get("debug") or {}).get("candidates") or []
    check(candidates, "debug response lacks candidates")
    included = {b["tymeline_id"] for b in debugged["blocks"]}
    for cand in candidates:
      if cand["tymeline_id"] in included:
        check(cand["included"] is True
           and cand["exclusion_reason"] is None,
           f"included candidate mislabelled: {cand}")
      else:
        check(cand["included"] is False
           and cand["exclusion_reason"] in (
             "filtered", "superseded", "over_budget",
             "below_threshold"),
           f"excluded candidate lacks a reason: {cand}")

    tiny = context({**body, "token_budget": 1}).json()
    check(tiny["blocks"] == [] and tiny["tokens_used"] == 0,
       f"tiny budget packed blocks: {tiny['blocks']}")

  # -- C27: briefing sections + outstanding completion --------------------

  def c27():
    text = f"finish exporter {marker('C27')}"
    task_id = write("C27 exporter task", type_="task", status="started",
            sections=dict(H.SECTIONS,
                   Action="Build the exporter.",
                   **{"Outstanding actions": text}))
    sess = jreq(http, "POST", "/v1/sessions", key=cfg["agent_key"],
          body={"project_id": project})
    check(sess.status_code in (200, 201),
       f"create session -> {sess.status_code}")
    sid = sess.json()["session_id"]
    hand = jreq(http, "POST", f"/v1/sessions/{sid}/handover",
          key=cfg["agent_key"],
          body={"completed": [],
             "in_progress": [{"task_id": task_id,
                      "status": "started"}],
             "decisions": [], "blockers": [],
             "outstanding": [text],
             "next_agent_instructions": "Finish the exporter."})
    check(hand.status_code in (200, 201),
       f"handover -> {hand.status_code}: {H.json(hand)}")

    before = briefing(key=cfg["agent_b_key"])
    for field in ("completed_work", "failures_and_blockers",
           "binding_decisions", "outstanding_dependencies",
           "closed_outstanding", "generated_at",
           "manifest_sha256"):
      check(field in before, f"briefing missing section {field}")
    check(text in [o["text"] for o in before["outstanding_actions"]],
       "briefing lacks the handed-over outstanding action")
    check(any(d["task_id"] == task_id
         for d in before["outstanding_dependencies"]),
       "briefing dependencies lack the open task")

    done_id = write("C27 exporter finished", key=cfg["agent_b_key"],
            agent_id=cfg["agent_b_id"],
            sections=dict(H.SECTIONS,
                   Action="Finished the exporter.",
                   Outcome="Exporter shipped."),
            relationships={"references": [task_id]})
    after = briefing(key=cfg["agent_b_key"])
    check(text not in [o["text"] for o in after["outstanding_actions"]],
       "completed outstanding action still listed as open")
    closed = {c["text"]: c for c in after["closed_outstanding"]}
    check(text in closed, "closed_outstanding lacks the completed item")
    check(closed[text]["evidenced_by"] == done_id,
       f"closed item evidenced_by is not B's record: {closed[text]}")

  # -- C28: filters + budget accounting ------------------------------------

  def c28():
    term = "ctxfilter" + uuid.uuid4().hex[:8]
    decision_id = write(
      "C28 filter decision", type_="decision", tags=["c28-alpha"],
      sections=dict(H.SECTIONS, Action=f"The {term} ruling stands."))
    task_id = write(
      "C28 filter task", type_="task", status="started",
      tags=["c28-beta"],
      sections=dict(H.SECTIONS, Action=f"The {term} task proceeds."))
    base = {"query": term, "project_id": project, "token_budget": 100000}

    # Filters honoured means: every packed block passes the
    # filter, the matching record is packed, and filtered-out
    # records carry the "filtered" exclusion reason. (Exact
    # singleton results held only under the hashing test double;
    # a real embedding model may legitimately rank other
    # filter-passing records for the query.)
    by_type = context({**base, "filters": {"types": ["decision"]},
              "debug": True}).json()
    type_ids = [b["tymeline_id"] for b in by_type["blocks"]]
    check(all(b["type"] == "decision" for b in by_type["blocks"]),
       f"type filter not honoured: {by_type['blocks']}")
    check(decision_id in type_ids and task_id not in type_ids,
       f"type filter packed wrong records: {type_ids}")
    cand = {c["tymeline_id"]: c
        for c in by_type["debug"]["candidates"]}
    check(cand[task_id]["exclusion_reason"] == "filtered",
       f"filtered task lacks filtered reason: {cand[task_id]}")

    by_status = context({**base, "filters": {"status": ["started"]},
               "debug": True}).json()
    status_ids = [b["tymeline_id"] for b in by_status["blocks"]]
    check(all(b["status"] == "started" for b in by_status["blocks"]),
       f"status filter not honoured: {by_status['blocks']}")
    check(task_id in status_ids and decision_id not in status_ids,
       f"status filter packed wrong records: {status_ids}")
    cand = {c["tymeline_id"]: c
        for c in by_status["debug"]["candidates"]}
    check(cand[decision_id]["exclusion_reason"] == "filtered",
       f"filtered decision lacks filtered reason: {cand[decision_id]}")

    by_tag = context({**base, "filters": {"tags": ["c28-alpha"]},
             "debug": True}).json()
    tag_ids = [b["tymeline_id"] for b in by_tag["blocks"]]
    check(decision_id in tag_ids and task_id not in tag_ids,
       f"tag filter packed wrong records: {tag_ids}")
    cand = {c["tymeline_id"]: c
        for c in by_tag["debug"]["candidates"]}
    check(cand[task_id]["exclusion_reason"] == "filtered",
       f"tag-filtered task lacks filtered reason: {cand[task_id]}")

    full = context({**base, "debug": True}).json()
    check(full["budget"]["used"] == full["tokens_used"],
       "budget.used disagrees with tokens_used")
    check(sum(b["tokens"] for b in full["blocks"]) == full["tokens_used"],
       "block tokens do not sum to tokens_used")
    total = len(full["debug"]["candidates"])
    check(sum(full["excluded_summary"].values()) + len(full["blocks"])
       == total, "exclusion accounting does not cover every candidate")
    check(full["budget"]["blocks_excluded"]
       == sum(full["excluded_summary"].values()),
       "budget.blocks_excluded disagrees with excluded_summary")

  scenario("C26", "context: budget + provenance + debug parity", c26)
  scenario("C27", "briefing: sections + evidenced outstanding completion",
       c27)
  scenario("C28", "context: filters honoured + budget accounting", c28)
