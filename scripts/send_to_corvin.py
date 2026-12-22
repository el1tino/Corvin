#!/usr/bin/env python3
"""Send an alert to Corvin from a SIEM. See docs/connect-a-siem.md.

Copy this one file to the machine the alerts come from. It needs Python and
nothing else, and nothing else of Corvin. It turns the alert into Corvin's
format, signs it and sends it, and tries again when Corvin is out of reach.

    python3 send_to_corvin.py --test
    python3 send_to_corvin.py --title "Ransomware on a file server" \\
        --reference case-42 --fact critical_services_affected=true

Splunk runs it as a custom alert action and Wazuh as a custom integration;
it tells them apart by how they call it. Everything else can run it with the
options above.

Only what Corvin needs is sent: a title, the alert's own ID, when it was
detected, where to find it, and the facts someone named. The log data stays
in the SIEM.
"""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ATTEMPTS = 3
TIMEOUT_SECONDS = 15
# A field (Splunk) or rule group (Wazuh) with this prefix is meant for
# Corvin: corvin_personal_data_involved is the fact personal_data_involved.
PREFIX = "corvin_"
LOCAL = ("localhost", "127.0.0.1", "::1")


class NotSent(Exception):
    """Why the alert did not reach Corvin."""


# --- the alert, in Corvin's format ---------------------------------------------------


def fact_value(text):
    """A fact as SIEMs write it, in the type Corvin expects."""
    if not isinstance(text, str):
        return text
    word = text.strip()
    if word.lower() in ("true", "yes"):
        return True
    if word.lower() in ("false", "no"):
        return False
    if re.fullmatch(r"-?\d+(\.\d+)?", word):
        return float(word) if "." in word else int(word)
    return word


def time_text(value):
    """ISO 8601 from a Unix time or an ISO time; None for anything else, so
    an odd clock format never keeps an alert from arriving."""
    text = str(value or "").strip()
    if re.fullmatch(r"\d{9,10}(\.\d+)?", text):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(text)))
    if re.fullmatch(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)", text):
        return text
    return None


def alert(title, reference=None, detected_at=None, description="", facts=None):
    payload = {"schema_version": 1, "title": " ".join(str(title).split())[:300] or "Alert without a title"}
    if description:
        payload["description"] = description
    if reference:
        payload["source_reference"] = str(reference)[:200]
    if time_text(detected_at):
        payload["detected_at"] = time_text(detected_at)
    if facts:
        payload["facts"] = facts
    return payload


def from_splunk(call):
    """`call` is what Splunk hands a custom alert action: the first result
    (or each one, with "For each result") and a link to the search."""
    result = call.get("result") or {}
    named = {k[len(PREFIX) :]: v for k, v in result.items() if k.startswith(PREFIX) and v not in ("", None)}
    # One search can fire for several results, so its ID alone is not enough.
    digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()[:12]
    reference = named.pop("reference", None) or f"{call.get('sid') or 'splunk'}-{digest}"
    title = named.pop("title", None) or call.get("search_name") or "Splunk alert"
    lines = [f"Splunk alert: {call.get('search_name') or 'unnamed search'}"]
    if result.get("host"):
        lines.append(f"Host: {result['host']}")
    if call.get("results_link"):
        lines.append(f"Results: {call['results_link']}")
    facts = {name: fact_value(value) for name, value in named.items()}
    return alert(title, reference, result.get("_time"), "\n".join(lines), facts)


def from_wazuh(event):
    rule, agent = event.get("rule") or {}, event.get("agent") or {}
    groups = [g for g in rule.get("groups") or [] if g.startswith(PREFIX)]
    lines = [f"Wazuh rule {rule.get('id', 'unknown')}, level {rule.get('level', 'unknown')}"]
    if agent.get("name"):
        lines.append(f"Agent: {agent['name']}")
    if event.get("id"):
        lines.append(f"Alert ID in Wazuh: {event['id']}")
    return alert(
        rule.get("description") or "Wazuh alert",
        event.get("id"),
        event.get("timestamp"),
        "\n".join(lines),
        {group[len(PREFIX) :]: True for group in groups},
    )


# --- sending -------------------------------------------------------------------------


def secret_key(secret):
    """The signing key. "file:/path" reads the secret from a file, so it need
    not stand in a configuration many people can open."""
    secret = secret or ""
    if secret.startswith("file:"):
        try:
            with open(secret[len("file:") :], encoding="utf-8") as file:
                secret = file.read()
        except OSError as exc:
            raise NotSent(f"The secret can't be read: {exc}") from exc
    secret = secret.strip()
    try:
        key = base64.b64decode(secret[len("whsec_") :], validate=True)
    except ValueError:
        key = b""
    if not secret.startswith("whsec_") or not key:
        raise NotSent('The secret must be "whsec_" and base64, as in WEBHOOK_SOURCES on the Corvin server')
    return key


def base_url(url):
    parts = urllib.parse.urlsplit((url or "").strip())
    if not parts.hostname or parts.scheme not in ("https", "http"):
        raise NotSent("Give Corvin's address, such as https://corvin.example.com")
    if parts.scheme == "http" and parts.hostname not in LOCAL:
        raise NotSent("Use https: the alert would cross the network unencrypted")
    path = parts.path.rstrip("/")
    if path.endswith("/webhook/incidents"):
        path = path[: -len("/webhook/incidents")]
    return f"{parts.scheme}://{parts.netloc}{path}"


def signed_headers(body, key, message_id):
    """Standard Webhooks: HMAC-SHA256 over "{id}.{timestamp}.{body}"."""
    timestamp = str(int(time.time()))
    digest = hmac.new(key, f"{message_id}.{timestamp}.".encode() + body, hashlib.sha256).digest()
    return {
        "Content-Type": "application/json",
        "webhook-id": message_id,
        "webhook-timestamp": timestamp,
        "webhook-signature": "v1," + base64.b64encode(digest).decode(),
    }


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirected POST arrives without its body, and the login page it may
    lead to would look like success."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _reason(error):
    try:
        detail = json.loads(error.read()).get("detail")
    except (ValueError, AttributeError, OSError):
        detail = None
    return f"{error.code}: {detail or error.reason}"


def send(payload, url, secret, pause=time.sleep):
    """Corvin's answer. Every attempt carries the same message ID, so an
    alert that did arrive the first time is not taken for a second one."""
    target, key = base_url(url) + "/webhook/incidents", secret_key(secret)
    body, message_id = json.dumps(payload).encode(), f"msg_{uuid.uuid4().hex}"
    opener = urllib.request.build_opener(_NoRedirects)
    for attempt in range(1, ATTEMPTS + 1):
        wait = 5 * attempt
        request = urllib.request.Request(target, body, signed_headers(body, key, message_id), method="POST")
        try:
            with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                answer = json.loads(response.read())
            if not isinstance(answer, dict) or not (answer.get("id") or answer.get("test")):
                raise ValueError("another service answered")
            return answer
        except urllib.error.HTTPError as exc:
            problem = f"Corvin answered {_reason(exc)}"
            if exc.code < 500 and exc.code != 429:
                raise NotSent(problem) from exc
            if exc.code == 429:
                wait = 60
        except ValueError as exc:
            raise NotSent(f"{target} did not answer like Corvin; check the address") from exc
        # No connection, a refused certificate, a timeout, or cut off halfway.
        except (OSError, http.client.HTTPException) as exc:
            problem = f"Corvin can't be reached: {getattr(exc, 'reason', exc)}"
        if attempt < ATTEMPTS:
            pause(wait)
    raise NotSent(f"{problem} (tried {ATTEMPTS} times)")


def report(payload, answer, url):
    """What to tell the person or the SIEM's log."""
    if answer.get("test"):
        return f"It works. Corvin knows this sender as {answer['source']}. No incident was opened."
    text = f"{base_url(url)}/incidents/{answer['id']}"
    if answer.get("repeat_delivery"):
        return f"Already in Corvin: {text}"
    return f"Sent to Corvin: {text}"


# --- how it is called ----------------------------------------------------------------


def _options(args):
    parser = argparse.ArgumentParser(description="Send an alert to Corvin.")
    parser.add_argument("--url", default=os.environ.get("CORVIN_URL"), help="or CORVIN_URL")
    parser.add_argument(
        "--secret-file", help="a file holding the sender's secret; or set CORVIN_WEBHOOK_SECRET"
    )
    parser.add_argument("--test", action="store_true", help="check the connection; opens no incident")
    parser.add_argument("--title")
    parser.add_argument("--reference", help="the alert's own ID; the same ID again is the same incident")
    parser.add_argument("--detected-at", help="ISO 8601 with a time zone, or a Unix time")
    parser.add_argument("--description", default="")
    parser.add_argument("--fact", action="append", default=[], metavar="NAME=VALUE", help="may be repeated")
    given = parser.parse_args(args)
    if not given.test and not given.title:
        parser.error("give --title, or --test to check the connection")
    wrong = [fact for fact in given.fact if "=" not in fact]
    if wrong:
        parser.error(f"--fact takes NAME=VALUE, not {wrong[0]!r}")
    if given.detected_at and not time_text(given.detected_at):
        parser.error("--detected-at takes 2026-03-10T08:00:00Z, or a Unix time")
    return given


def read_call(args):
    """The payload, Corvin's address and the secret, from whoever called."""
    if args[:1] == ["--execute"]:
        call = json.load(sys.stdin)
        settings = call.get("configuration") or {}
        return from_splunk(call), settings.get("url"), settings.get("secret")
    if len(args) >= 3 and not args[0].startswith("-"):
        with open(args[0], encoding="utf-8") as file:
            return from_wazuh(json.load(file)), args[2], args[1]
    given = _options(args)
    secret = f"file:{given.secret_file}" if given.secret_file else os.environ.get("CORVIN_WEBHOOK_SECRET")
    if given.test:
        return {**alert("Connection test"), "test": True}, given.url, secret
    facts = {name.strip(): fact_value(value) for name, _, value in (f.partition("=") for f in given.fact)}
    payload = alert(given.title, given.reference, given.detected_at, given.description, facts)
    return payload, given.url, secret


def main(args=None):
    try:
        payload, url, secret = read_call(sys.argv[1:] if args is None else args)
        answer = send(payload, url, secret)
        print(report(payload, answer, url))
        if answer.get("unknown_facts"):
            names = ", ".join(answer["unknown_facts"])
            print(f"Corvin has no fact by this name, so it decides nothing: {names}", file=sys.stderr)
    except (NotSent, OSError, ValueError) as exc:
        print(f"Not sent to Corvin. {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
