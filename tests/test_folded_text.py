"""What a page folds behind a click is never what someone needs during an
incident: what is due and when, what to do, and what is missing."""

from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, bearer, classify_and_confirm, post_webhook
from test_mas_form import _reportable as _reportable_in_singapore
from test_uk_form import SETTINGS as UK_SETTINGS
from test_uk_form import _alert, _start


class _Seen(HTMLParser):
    """The text and the field names outside every closed <details>."""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.closed = 0  # closed <details> around the current place
        self.details: list[bool] = []
        self.summaries: list[bool] = []
        self.text: list[str] = []
        self.names: set[str] = set()
        self.feed(page)

    def _hidden(self) -> bool:
        # The summary of a closed <details> shows, unless another one around it is closed.
        return self.closed - bool(self.summaries and self.summaries[-1]) > 0

    def handle_starttag(self, tag, attrs):
        given = dict(attrs)
        if tag == "details":
            self.details.append("open" not in given)
            self.closed += "open" not in given
        elif tag == "summary":
            self.summaries.append(self.details[-1])
        elif "name" in given and not self._hidden():
            self.names.add(given["name"])

    def handle_endtag(self, tag):
        if tag == "details":
            self.closed -= self.details.pop()
        elif tag == "summary":
            self.summaries.pop()

    def handle_data(self, data):
        if not self._hidden():
            self.text.append(data)


def _look(client, path: str) -> tuple[_Seen, str]:
    page = client.get(path)
    assert page.status_code == 200
    seen = _Seen(page.text)
    return seen, re.sub(r"\s+", " ", " ".join(seen.text))


def _sign_in(client) -> None:
    client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})


def _eu(client) -> str:
    incident_id = post_webhook(client, DEMO_WEBHOOK_PAYLOAD)["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def _uk(client) -> str:
    _start(client, **UK_SETTINGS)
    incident_id = _alert(client)
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


COUNTRIES = {"dora-form": _eu, "uk-form": _uk, "mas-form": _reportable_in_singapore}


@pytest.mark.parametrize("form", COUNTRIES)
def test_what_is_due_and_what_to_do_is_never_folded_away(app_client, form):
    incident_id = COUNTRIES[form](app_client)
    _sign_in(app_client)
    _, text = _look(app_client, f"/incidents/{incident_id}")
    shown = app_client.get(f"/api/incidents/{incident_id}", headers=bearer(app_client, "compliance")).json()
    due = [d for clock in shown["clocks"]["frameworks"].values() for d in clock["deadlines"]]
    assert due and "Remaining" in text
    for deadline in due:
        day, time = deadline["due_at"][:10], deadline["due_at"][11:16]
        assert deadline["label"] in text and f"{day} {time} UTC" in text
    for duty in shown["duties"]:
        assert duty["what"] in text, duty["what"]


@pytest.mark.parametrize("form", COUNTRIES)
def test_every_missing_answer_has_its_question_in_sight(app_client, form):
    incident_id = COUNTRIES[form](app_client)
    _sign_in(app_client)
    path = f"/incidents/{incident_id}/{form}"
    api = app_client.get(f"/api{path}", headers=bearer(app_client, "compliance")).json()
    given = {f.get("key") or f.get("number") for f in api["fields"] if f.get("source")}
    to_answer = set(api["missing"]) - given
    seen, text = _look(app_client, path)
    assert to_answer and to_answer <= seen.names
    assert f"{len(api['missing'])} answers missing" in text


def test_the_law_behind_a_date_is_one_click_away(app_client):
    incident_id = _eu(app_client)
    _sign_in(app_client)
    _, text = _look(app_client, f"/incidents/{incident_id}")
    law = "2025/301, Article 5"
    assert "Where these dates come from" in text and law not in text
    assert law in app_client.get(f"/incidents/{incident_id}").text
