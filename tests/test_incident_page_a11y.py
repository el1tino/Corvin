"""Small accessibility and wording checks on the incident page, found in a
browser walkthrough: every form field has a label a screen reader can
announce, and an advisory is not dressed up as an error."""

import re
from html.parser import HTMLParser

from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, bearer, classify_and_confirm, post_webhook


class _Fields(HTMLParser):
    """Collects form fields and the ids that a <label for=...> points at."""

    def __init__(self):
        super().__init__()
        self.fields: list[dict] = []
        self.label_for: set[str] = set()
        self.ids: list[str] = []
        self._in_label = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "label":
            self._in_label += 1
            if a.get("for"):
                self.label_for.add(a["for"])
        elif tag in ("input", "select", "textarea") and a.get("type") not in ("hidden", "submit", "button"):
            self.fields.append({**a, "_tag": tag, "_wrapped": self._in_label > 0})

    def handle_endtag(self, tag):
        if tag == "label" and self._in_label:
            self._in_label -= 1


def _page_with_open_draft(app_client) -> str:
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    resp = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    )
    assert resp.status_code == 201, resp.text
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}")
    assert page.status_code == 200
    return page.text


def test_every_field_on_the_incident_page_has_a_label(app_client):
    parser = _Fields()
    parser.feed(_page_with_open_draft(app_client))

    names = {f.get("name") for f in parser.fields}
    assert {"detected_at", "awareness_at", "content"} <= names
    unlabelled = [
        f"{f['_tag']} name={f.get('name')}"
        for f in parser.fields
        if not (
            f["_wrapped"]
            or f.get("aria-label")
            or f.get("aria-labelledby")
            or (f.get("id") and f["id"] in parser.label_for)
        )
    ]
    assert unlabelled == []
    duplicates = {i for i in parser.ids if parser.ids.count(i) > 1}
    assert duplicates == set()


def test_the_article_34_advisory_is_a_warning_not_an_error(app_client):
    page = _page_with_open_draft(app_client)
    [notice] = re.findall(r'<div class="([^"]*also-due[^"]*)"', page)
    assert "Tell the people affected by the breach" in page.split("also-due", 1)[1]
    assert "flash-warn" in notice
    assert "flash-error" not in notice
