from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from agent_applications.trustbridge_demo import web_app
from security_extensions.trustbridge.tokens import decode_grant, sign


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setattr(web_app, "CLIENT_ID", "test-client")
    monkeypatch.setattr(web_app, "CLIENT_SECRET", "test-secret")
    return TestClient(web_app.app)


def signed_in(client: TestClient, email: str = "alice@example.com") -> TestClient:
    cookie = sign({"email": email, "exp": 9e12}, web_app.WEB_SECRET)
    client.cookies.set(web_app.SESSION_COOKIE, cookie)
    return client


def test_login_redirects_to_google_with_identity_scope_and_pkce(client) -> None:
    response = client.get("/auth/login", follow_redirects=False)
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert response.headers["location"].startswith(web_app.GOOGLE_AUTH)
    assert query["scope"] == ["openid email"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == [web_app.REDIRECT_URI]
    assert web_app.SESSION_COOKIE in response.cookies


def test_callback_rejects_missing_or_forged_state(client) -> None:
    assert "invalid state" in client.get("/auth/callback?code=x&state=y").text
    client.get("/auth/login", follow_redirects=False)
    assert "invalid state" in client.get("/auth/callback?code=x&state=forged").text


def test_requests_require_sign_in_and_a_forged_cookie_is_ignored(client) -> None:
    response = client.post("/request", content="task=save_only", follow_redirects=False)
    assert response.status_code == 303
    client.cookies.set(web_app.SESSION_COOKIE, sign({"email": "eve@x", "exp": 9e12}, "wrong"))
    assert "Sign in with Google" in client.get("/").text


def test_signed_in_page_lists_tasks(client) -> None:
    page = signed_in(client).get("/").text
    assert "alice@example.com" in page
    for task in web_app.TASKS:
        assert task in page


def test_grant_comes_only_from_the_signed_in_user_and_form() -> None:
    text, token = web_app.build_request(
        "alice@example.com", "email_manager", "q3_report.txt",
        {"send_email.to": "bob@northwind.com", "send_email.cc": ""},
    )
    grant = decode_grant(token, web_app.GRANT_SECRET)
    assert grant["user"] == "alice@example.com"
    assert grant["allow"] == ["read_document", "send_email"]
    assert grant["constraints"] == {"send_email": {"to": ["bob@northwind.com"]}}
    assert "bob@northwind.com" in text

    with pytest.raises(ValueError, match="required"):
        web_app.build_request("alice@example.com", "email_manager", "q3_report.txt", {})
    with pytest.raises(ValueError, match="document"):
        web_app.build_request("alice@example.com", "save_only", "../secrets.txt", {})
