"""A file sent where a form expects text is refused like an empty field.

A browser never does this on Corvin's own forms, but anyone signed in can
send one; it used to end in a server error.
"""

import pytest
from conftest import PASSWORD, USERS

A_FILE = ("note.txt", b"hello", "text/plain")


@pytest.mark.parametrize(
    ("role", "url", "fields"),
    [
        ("admin", "/settings", ["org_name", "entity_type", "timezone", "retention_incident", "reason"]),
        ("admin", "/users", ["email", "full_name", "role", "password"]),
        ("analyst", "/account/password", ["current_password", "new_password", "confirm_password"]),
        ("analyst", "/incidents/new", ["title", "description", "detected_at", "awareness_at", "time_zone"]),
    ],
)
def test_a_file_in_place_of_text_is_an_empty_field_not_a_server_error(app_client, role, url, fields):
    app_client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})
    for field in fields:
        response = app_client.post(url, files={field: A_FILE}, follow_redirects=False)
        assert response.status_code < 500, (url, field, response.status_code)
        assert "UploadFile" not in response.text + response.headers.get("location", ""), (url, field)
