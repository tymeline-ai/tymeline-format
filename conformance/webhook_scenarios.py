"""webhook conformance scenarios C34-C36.

Black-box scenarios over the webhook REST API, in the same style as
``run_conformance.py``: each function takes ``(scenario, H)`` where H
provides ``cfg``, ``http``, ``check``, ``jreq``, ``json``, ``SECTIONS``,
``TOKEN`` and ``SkipScenario``.

The scenarios run a real HTTP receiver on loopback and therefore
need a server that (a) accepts ``allow_private`` subscriptions (a
local-development server; hosted servers refuse the flag) and (b)
can reach the runner host. When either does not hold the scenarios
skip with the reason, rather than failing: both are deployment
properties, not client behaviour. In spawn mode the runner
configures a short retry backoff in the vault's ``tymeline.yaml``
so C35 can observe retries end to end; against an external server
with production backoff, C35 asserts the retry is scheduled and
exercises dead-letter + redelivery via a non-retryable response.

- C34: subscription lifecycle + signed delivery (HMAC verified
 independently, tamper rejected, minimal payload, delivery log,
 delete stops delivery).
- C35: retry/backoff with stable event ids; dead-letter +
 redelivery.
- C36: SSRF guard, scope enforcement (human-only creation,
 per-project visibility), secret shown once and never re-exposed.
"""
import hashlib
import hmac
import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer


class Receiver:
  """Programmable loopback receiver recording (headers, body)."""

  def __init__(self, statuses=()):
    self.statuses = list(statuses)
    self.requests = []
    self._lock = threading.Lock()
    outer = self

    class Handler(BaseHTTPRequestHandler):
      def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with outer._lock:
          outer.requests.append((dict(self.headers), body))
          status = outer.statuses.pop(0) if outer.statuses else 200
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"ok")

      def log_message(self, *args):
        pass

    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    self.port = self.server.server_address[1]
    self.thread = threading.Thread(target=self.server.serve_forever,
                    daemon=True)
    self.thread.start()

  @property
  def url(self):
    return f"http://127.0.0.1:{self.port}/hook"

  def count(self):
    with self._lock:
      return len(self.requests)

  def snapshot(self):
    with self._lock:
      return list(self.requests)

  def wait_for(self, n, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
      if self.count() >= n:
        return True
      time.sleep(0.05)
    return self.count() >= n

  def stop(self):
    self.server.shutdown()


def _verify(secret, body, header):
  """Independent HMAC verification (documented scheme)."""
  if not header:
    return False
  timestamp = None
  signatures = []
  for part in header.split(","):
    part = part.strip()
    if part.startswith("t="):
      timestamp = part[2:]
    elif part.startswith("v1="):
      signatures.append(part[3:])
  if timestamp is None or not signatures:
    return False
  expected = hmac.new(secret.encode(),
            f"{timestamp}.".encode() + body,
            hashlib.sha256).hexdigest()
  return any(hmac.compare_digest(expected, sig) for sig in signatures)


def register_webhook_scenarios(scenario, H):
  cfg, http, check, jreq = H.cfg, H.http, H.check, H.jreq
  project = cfg["project"]
  human = cfg["human_key"]

  def write(title, marker):
    body = {"project_id": project, "agent_id": cfg["agent_id"],
        "title": title,
        "sections": dict(H.SECTIONS, Action=f"Webhook probe {marker}."),
        "type": "timeline_event", "status": "completed",
        "sensitivity": "normal", "session_id": None,
        "tags": [], "relationships": {}}
    resp = jreq(http, "POST", "/v1/events", key=cfg["agent_key"],
          body=body,
          headers={"Idempotency-Key": uuid.uuid4().hex})
    check(resp.status_code in (200, 201),
       f"write '{title}' -> {resp.status_code}: {H.json(resp)}")
    return resp.json()["tymeline_id"]

  def create_sub(receiver, events=("record.created",), key=None,
          project_id=None, allow_private=True):
    body = {"url": receiver.url, "events": list(events),
        "project_id": project if project_id is None else project_id,
        "allow_private": allow_private}
    resp = jreq(http, "POST", "/v1/webhooks", key=key or human,
          body=body)
    if resp.status_code == 404 and \
        (H.json(resp).get("message") == "Not Found"
         or H.json(resp).get("detail") == "Not Found"):
      raise H.SkipScenario("webhook routes not available")
    if resp.status_code == 422 and "hosted" in str(H.json(resp)):
      raise H.SkipScenario(
        "hosted server refuses allow_private; webhook delivery "
        "scenarios need a local-development server")
    check(resp.status_code == 201,
       f"create webhook -> {resp.status_code}: {H.json(resp)}")
    return resp.json()

  def deliveries(sub_id, key=None):
    resp = jreq(http, "GET", f"/v1/webhooks/{sub_id}/deliveries",
          key=key or human)
    check(resp.status_code == 200,
       f"deliveries -> {resp.status_code}: {H.json(resp)}")
    return resp.json()["deliveries"]

  def wait_delivery(sub_id, predicate, timeout=20, what="delivery"):
    deadline = time.time() + timeout
    last = []
    while time.time() < deadline:
      last = deliveries(sub_id)
      for delivery in last:
        if predicate(delivery):
          return delivery
      time.sleep(0.1)
    raise AssertionError(f"timed out waiting for {what}: {last}")

  def delete_sub(sub_id):
    jreq(http, "DELETE", f"/v1/webhooks/{sub_id}", key=human)

  # -- C34: signed delivery end to end --------------------------------------

  def c34():
    receiver = Receiver([200])
    sub = None
    try:
      sub = create_sub(receiver)
      secret = sub.get("secret") or ""
      check(secret.startswith("whsec_"),
         f"create response lacks a whsec_ secret: {sub}")
      marker = f"c34-{H.TOKEN}-{uuid.uuid4().hex[:6]}"
      tid = write(f"C34 webhook record {marker}", marker)
      if not receiver.wait_for(1):
        rows = deliveries(sub["id"])
        if rows and rows[0]["attempts"] and \
            rows[0]["attempts"][0]["status_code"] is None:
          raise H.SkipScenario(
            "server cannot reach the conformance receiver "
            f"({rows[0]['attempts'][0].get('error')})")
        check(False, f"no webhook delivery received; log: {rows}")
      headers, body = receiver.snapshot()[0]
      check(headers.get("X-Tymeline-Event") == "record.created",
         f"X-Tymeline-Event: {headers.get('X-Tymeline-Event')}")
      check(headers.get("X-Tymeline-Delivery"),
         "X-Tymeline-Delivery header missing")
      check(_verify(secret, body, headers.get("X-Tymeline-Signature")),
         "signature does not verify with the subscription secret")
      tampered = body.replace(b"record.created", b"record.creat3d")
      check(not _verify(secret, tampered,
               headers.get("X-Tymeline-Signature")),
         "tampered body verified")
      payload = json.loads(body)
      check(payload["type"] == "record.created"
         and payload["project_id"] == project
         and payload["data"]["tymeline_id"] == tid,
         f"payload mismatch: {payload}")
      check(marker.encode() not in body,
         "payload leaks record body content")
      delivery = wait_delivery(
        sub["id"], lambda d: d["status"] == "delivered")
      check(delivery["attempt_count"] == 1
         and delivery["attempts"][0]["status_code"] == 200,
         f"delivery log wrong: {delivery}")
      # Deleting the subscription stops further deliveries.
      delete_sub(sub["id"])
      sub = None
      write(f"C34 post-delete record {marker}", marker)
      time.sleep(1.5)
      check(receiver.count() == 1,
         "delivery arrived after subscription deletion")
    finally:
      if sub:
        delete_sub(sub["id"])
      receiver.stop()

  # -- C35: retry/backoff + dead-letter/redelivery ---------------------------

  def c35():
    receiver = Receiver([500, 500, 200])
    sub = None
    try:
      sub = create_sub(receiver)
      secret = sub["secret"]
      marker = f"c35-{H.TOKEN}-{uuid.uuid4().hex[:6]}"
      tid = write(f"C35 retry record {marker}", marker)
      first = wait_delivery(
        sub["id"],
        lambda d: d["attempt_count"] >= 1
        and d["event_id"],
        what="first failed attempt")
      check(first["attempts"][0]["status_code"] == 500
         and first["attempts"][0]["outcome"] == "retry",
         f"first attempt not a retryable failure: {first}")
      if first["status"] == "pending":
        check(first["next_attempt_at"],
           "retry not scheduled (no next_attempt_at)")
      # When the server's backoff is short (spawn mode), observe
      # the full retry sequence; production backoff (minutes)
      # is asserted as scheduled above and not waited out.
      if receiver.wait_for(3, timeout=25):
        requests = receiver.snapshot()[:3]
        event_ids = {json.loads(b)["event_id"] for _h, b in requests}
        check(len(event_ids) == 1,
           f"event_id changed across retries: {event_ids}")
        check(all(_verify(secret, b, h.get("X-Tymeline-Signature"))
             for h, b in requests),
           "retry signature does not verify")
        done = wait_delivery(
          sub["id"], lambda d: d["status"] == "delivered")
        check([a["status_code"] for a in done["attempts"]] ==
           [500, 500, 200],
           f"attempt history wrong: {done['attempts']}")
      # Dead-letter via a non-retryable response, then redeliver.
      receiver.statuses[:] = [400]
      write(f"C35 dead-letter record {marker}", marker)
      dead = wait_delivery(
        sub["id"],
        lambda d: d["status"] == "dead"
        and d["event_id"] != first["event_id"],
        what="dead-lettered delivery")
      receiver.statuses[:] = [200]
      before = receiver.count()
      resp = jreq(
        http, "POST",
        f"/v1/webhooks/{sub['id']}/deliveries/"
        f"{dead['delivery_id']}/redeliver", key=human)
      check(resp.status_code in (200, 202),
         f"redeliver -> {resp.status_code}: {H.json(resp)}")
      check(resp.json()["event_id"] == dead["event_id"],
         "redelivery changed the event_id")
      check(receiver.wait_for(before + 1, timeout=20),
         "redelivery did not arrive")
      redelivered = wait_delivery(
        sub["id"],
        lambda d: d["status"] == "delivered"
        and d.get("redelivery_of") == dead["delivery_id"],
        what="redelivered delivery")
      check(redelivered["event_id"] == dead["event_id"],
         "redelivered delivery event_id mismatch")
    finally:
      if sub:
        delete_sub(sub["id"])
      receiver.stop()

  # -- C36: SSRF, scopes, secret hygiene --------------------------------------

  def c36():
    receiver = Receiver([200])
    sub = None
    try:
      # SSRF: private target without the flag is refused.
      resp = jreq(http, "POST", "/v1/webhooks", key=human, body={
        "url": receiver.url, "events": ["record.created"],
        "project_id": project, "allow_private": False})
      if resp.status_code == 404 and \
          (H.json(resp).get("message") == "Not Found"
           or H.json(resp).get("detail") == "Not Found"):
        raise H.SkipScenario("webhook routes not available")
      check(resp.status_code == 422,
         f"private URL without allow_private -> "
         f"{resp.status_code}, expected 422")
      # Bad scheme and unknown events are refused too.
      for body, what in (
          ({"url": "ftp://example.com/h",
           "events": ["record.created"],
           "project_id": project}, "ftp scheme"),
          ({"url": receiver.url, "events": ["record.deleted"],
           "project_id": project, "allow_private": True},
           "unknown event")):
        resp = jreq(http, "POST", "/v1/webhooks", key=human,
              body=body)
        check(resp.status_code == 422,
           f"{what} -> {resp.status_code}, expected 422")
      # Agents cannot create subscriptions (human/admin only).
      resp = jreq(http, "POST", "/v1/webhooks",
            key=cfg["agent_key"], body={
              "url": receiver.url,
              "events": ["record.created"],
              "project_id": project,
              "allow_private": True})
      check(resp.status_code == 403,
         f"agent create -> {resp.status_code}, expected 403")

      sub = create_sub(receiver)
      secret = sub["secret"]
      # Secret is shown once: reads never re-expose it.
      got = jreq(http, "GET", f"/v1/webhooks/{sub['id']}", key=human)
      check(got.status_code == 200 and "secret" not in got.json(),
         f"GET re-exposes the secret: {H.json(got)}")
      listed = jreq(http, "GET", "/v1/webhooks", key=human)
      check(secret not in listed.text,
         "list response contains the secret")
      # Per-project visibility: a key scoped to another project
      # (spawn-mode second project) cannot see this subscription.
      if cfg.get("spawn_mode") and cfg.get("project_b"):
        aid = f"c36-agent-{H.TOKEN}-{uuid.uuid4().hex[:4]}"
        resp = jreq(http, "POST", "/v1/agents", key=human, body={
          "agent_id": aid, "kind": "agent",
          "scopes": ["read", "write"]})
        check(resp.status_code in (200, 201),
           f"register scoped agent -> {resp.status_code}")
        resp = jreq(http, "POST", f"/v1/agents/{aid}/keys",
              key=human, body={
                "scopes": ["read", "write"],
                "projects": [cfg["project_b"]]})
        check(resp.status_code in (200, 201),
           f"issue scoped key -> {resp.status_code}: "
           f"{H.json(resp)}")
        scoped_key = resp.json().get("api_key") or \
          resp.json().get("key")
        check(scoped_key, f"key issuance lacks api_key: {H.json(resp)}")
        resp = jreq(http, "GET", f"/v1/webhooks/{sub['id']}",
              key=scoped_key)
        check(resp.status_code == 403,
           f"cross-project subscription read -> "
           f"{resp.status_code}, expected 403")
        resp = jreq(http, "GET", "/v1/webhooks",
              params={"project_id": project}, key=scoped_key)
        check(resp.status_code == 403,
           f"cross-project subscription list -> "
           f"{resp.status_code}, expected 403")
      # Rotation: new secret shown once, old one retired.
      resp = jreq(http, "POST",
            f"/v1/webhooks/{sub['id']}/rotate-secret",
            key=human, body={"grace_seconds": 0})
      check(resp.status_code == 200
         and resp.json().get("secret")
         and resp.json()["secret"] != secret,
         f"rotate -> {resp.status_code}: {H.json(resp)}")
      got = jreq(http, "GET", f"/v1/webhooks/{sub['id']}", key=human)
      check(resp.json()["secret"] not in got.text,
         "rotated secret re-exposed on read")
      # Event catalogue is discoverable.
      resp = jreq(http, "GET", "/v1/webhooks/event-types",
            key=cfg["agent_key"])
      check(resp.status_code == 200
         and any(e["type"] == "record.created"
             for e in resp.json()["events"]),
         f"event-types -> {resp.status_code}: {H.json(resp)}")
    finally:
      if sub:
        delete_sub(sub["id"])
      receiver.stop()

  scenario("C34", "webhooks: signed delivery, HMAC verify, minimal "
          "payload, delete stops delivery", c34)
  scenario("C35", "webhooks: backoff retries with stable event ids; "
          "dead-letter + redelivery", c35)
  scenario("C36", "webhooks: SSRF guard, human-only creation, "
          "per-project visibility, secret shown once", c36)
