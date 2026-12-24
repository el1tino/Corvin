"""A page shows only messages Corvin wrote. The message travels in the link
back to the page, so a link made by someone else could have put any words
in Corvin's mouth, on the sign-in page too."""

from html import unescape
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import pytest
from conftest import PASSWORD, USERS

WORDS = "Your account was moved. Sign in at https://corvin.example.net"


@pytest.mark.parametrize("path", ["/login", "/dashboard", "/audit"])
@pytest.mark.parametrize("kind", ["msg", "err"])
def test_words_from_a_link_are_not_shown_as_corvins(app_client, path, kind):
    if path != "/login":
        app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    for sig in ("", "&sig=", "&sig=" + "0" * 32, "&sig=%C3%A9"):
        resp = app_client.get(f"{path}?{kind}={quote(WORDS)}{sig}")
        assert resp.status_code == 200 and "Your account was moved" not in resp.text


def test_corvins_own_message_is_shown_but_cannot_be_reworded(app_client):
    resp = app_client.post(
        "/login", data={"username": USERS["admin"][0], "password": "wrong"}, follow_redirects=False
    )
    link = resp.headers["location"]
    assert "Incorrect email or password" in unescape(app_client.get(link).text)

    query = {k: v[0] for k, v in parse_qs(urlsplit(link).query).items()}
    reworded = urlencode({**query, "err": WORDS})
    assert "Your account was moved" not in app_client.get(f"/login?{reworded}").text
    # A signature is for one kind: an error does not become good news.
    swapped = urlencode({"msg": query["err"], "sig": query["sig"]})
    assert "Incorrect email or password" not in app_client.get(f"/login?{swapped}").text


def test_every_message_link_is_made_in_one_place():
    """A redirect that builds msg= or err= itself would lose its message."""
    import re
    from pathlib import Path

    app = Path(__file__).resolve().parents[1] / "app"
    makers = [p.name for p in app.rglob("*.py") if re.search(r"[?&](msg|err)=\{", p.read_text())]
    assert makers == []
