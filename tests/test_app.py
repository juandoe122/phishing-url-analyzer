import pytest

from analyzer.blacklist import Allowlist, Blacklist
from app import create_app


@pytest.fixture
def client():
    return create_app(use_lists=False).test_client()


def html(resp) -> str:
    return resp.get_data(as_text=True)


def test_home_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "Phishing URL Risk Analyzer" in html(r)


def test_safe_url(client):
    page = html(client.post("/", data={"url": "https://example.com/"}))
    assert "Safe" in page
    assert "Risk score: 0 / 100" in page


def test_high_risk_url_shows_reasons(client):
    page = html(client.post("/", data={"url": "http://paypal.com@192.168.1.1/secure/login"}))
    assert "High Risk" in page
    assert "at_symbol" in page
    assert "ip_host" in page


def test_empty_url_shows_error(client):
    page = html(client.post("/", data={"url": "   "}))
    assert "Please enter a URL." in page


def test_unparseable_url_shows_error(client):
    r = client.post("/", data={"url": "http://"})
    assert r.status_code == 200
    assert 'class="error"' in html(r)


def test_too_long_url_rejected(client):
    page = html(client.post("/", data={"url": "http://a.com/" + "x" * 3000}))
    assert "too long" in page


def test_user_input_is_escaped_and_not_linked(client):
    page = html(client.post("/", data={"url": "http://a.com/<script>alert(1)</script>"}))
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert 'href="http://a.com' not in page        # analysed URLs must never be clickable


def test_blacklist_hit_in_web_ui():
    bl = Blacklist(":memory:")
    bl.replace_source("openphish", ["http://evil-login.xyz/verify"])
    c = create_app(blacklist=bl, use_lists=False).test_client()
    page = html(c.post("/", data={"url": "http://evil-login.xyz/verify"}))
    assert "High Risk" in page
    assert "openphish" in page
    bl.close()


def test_allowlist_note_in_web_ui():
    c = create_app(allowlist=Allowlist({"google.com"}), use_lists=False).test_client()
    page = html(c.post("/", data={"url": "https://www.google.com/login/verify"}))
    assert "Safe" in page
    assert "allowlist" in page


def test_api_returns_json(client):
    r = client.post("/api/analyze", json={"url": "http://192.168.1.1/login"})
    assert r.status_code == 200
    data = r.get_json()
    assert data["verdict"] in ("Safe", "Suspicious", "High Risk")
    assert "score" in data and "reasons" in data


@pytest.mark.parametrize("payload", [{}, {"url": ""}, {"url": "http://"}, {"url": "a" * 3000}])
def test_api_rejects_bad_input(client, payload):
    r = client.post("/api/analyze", json=payload)
    assert r.status_code == 400
    assert "error" in r.get_json()


def test_api_rejects_non_json(client):
    r = client.post("/api/analyze", data="not json", content_type="text/plain")
    assert r.status_code == 400