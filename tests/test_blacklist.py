import pytest

from analyzer.blacklist import Allowlist, Blacklist
from analyzer.engine import analyze
from analyzer.feeds import parse_openphish, parse_phishtank_csv
from analyzer.normalizer import normalize


@pytest.fixture
def bl():
    b = Blacklist(":memory:")
    yield b
    b.close()


# ---------- Blacklist ----------
def test_exact_url_match_ignores_scheme_and_trailing_slash(bl):
    bl.replace_source("openphish", ["http://Evil-Login.xyz/verify/"])
    m = bl.check(normalize("https://evil-login.xyz/verify"))
    assert m is not None
    assert m.level == "url"
    assert m.source == "openphish"


def test_custom_domain_matches_any_path_and_subdomain(bl):
    bl.replace_source("custom", ["evil-login.xyz"])
    assert bl.check(normalize("http://evil-login.xyz/anything")).level == "domain"
    assert bl.check(normalize("http://a.b.evil-login.xyz/x")) is not None


def test_root_url_flags_whole_host(bl):
    bl.replace_source("openphish", ["http://www.evil-login.xyz/"])
    assert bl.check(normalize("http://www.evil-login.xyz/other/page")) is not None


def test_deep_url_does_not_flag_whole_domain(bl):
    bl.replace_source("openphish", ["http://evil-login.xyz/a/b.php"])
    assert bl.check(normalize("http://evil-login.xyz/a/b.php")) is not None
    assert bl.check(normalize("http://evil-login.xyz/other")) is None


def test_shared_hosting_subdomain_does_not_flag_siblings(bl):
    bl.replace_source("openphish", ["http://foo.blogspot.com/"])
    assert bl.check(normalize("http://foo.blogspot.com/x")) is not None
    assert bl.check(normalize("http://bar.blogspot.com/")) is None


def test_clean_url_no_match(bl):
    bl.replace_source("custom", ["evil-login.xyz"])
    assert bl.check(normalize("https://example.com/")) is None


def test_replace_source_only_touches_that_source(bl):
    bl.replace_source("a", ["evil1.xyz"])
    bl.replace_source("b", ["evil2.xyz"])
    bl.replace_source("a", ["evil3.xyz"])
    assert bl.check(normalize("http://evil1.xyz/")) is None
    assert bl.check(normalize("http://evil2.xyz/")) is not None
    assert bl.check(normalize("http://evil3.xyz/")) is not None


def test_lines_comments_blank_and_invalid_are_skipped(bl):
    added = bl.replace_source("custom", [
        "# comment", "", "evil.xyz", "http://phish-site.org/login", "http://",
    ])
    assert added == 2
    assert bl.stats() == {"custom": 2}      # 1 domain + 1 url + 1 url-derived? see note below


# ---------- Allowlist ----------
def test_allowlist_matches_registered_domain():
    al = Allowlist({"google.com"})
    assert al.contains(normalize("https://mail.google.com/"))
    assert not al.contains(normalize("https://google.com.evil.xyz/"))


def test_allowlist_ignores_ip():
    assert not Allowlist({"192.168.1.1"}).contains(normalize("http://192.168.1.1/"))


def test_allowlist_from_file_supports_tranco_format(tmp_path):
    f = tmp_path / "list.txt"
    f.write_text("1,google.com\n2,Facebook.com\n# c\nexample.org\n", encoding="utf-8")
    al = Allowlist.from_file(f)
    assert al.domains == {"google.com", "facebook.com", "example.org"}
    assert Allowlist.from_file(f, limit=1).domains == {"google.com"}


def test_allowlist_missing_file_is_empty(tmp_path):
    assert Allowlist.from_file(tmp_path / "nope.txt").domains == set()


# ---------- Feed parsers ----------
def test_parse_openphish():
    text = "http://a.com/x\n\n  https://b.com/y \nnot a url\n"
    assert parse_openphish(text) == ["http://a.com/x", "https://b.com/y"]


def test_parse_phishtank_csv():
    text = (
        "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
        "1,http://a.com/x,http://d/1,t,yes,t,yes,Bank\n"
        "2,https://b.com/y,http://d/2,t,yes,t,yes,Other\n"
    )
    assert parse_phishtank_csv(text) == ["http://a.com/x", "https://b.com/y"]


# ---------- Engine integration ----------
def test_blacklist_hit_is_high_risk(bl):
    bl.replace_source("openphish", ["http://evil-login.xyz/verify"])
    r = analyze("https://evil-login.xyz/verify", blacklist=bl)
    assert r["verdict"] == "High Risk"
    assert r["score"] == 100
    assert r["decided_by"] == "blacklist"
    assert r["reasons"][0]["name"] == "blacklist_match"
    assert "openphish" in r["reasons"][0]["explanation"]


def test_custom_domain_hit_via_engine(bl):
    bl.replace_source("custom", ["evil-login.xyz"])
    r = analyze("http://sub.evil-login.xyz/any", blacklist=bl)
    assert r["verdict"] == "High Risk"


def test_allowlist_skips_heuristics():
    url = "https://www.google-analytics.com/collect"
    assert analyze(url)["score"] > 0           # brand_impersonation false positive
    r = analyze(url, allowlist=Allowlist({"google-analytics.com"}))
    assert r["score"] == 0
    assert r["verdict"] == "Safe"
    assert r["decided_by"] == "allowlist"
    assert r["notes"]


def test_blacklist_beats_allowlist(bl):
    bl.replace_source("custom", ["https://docs.google.com/forms/phish"])
    r = analyze("https://docs.google.com/forms/phish",
                blacklist=bl, allowlist=Allowlist({"google.com"}))
    assert r["verdict"] == "High Risk"


def test_heuristics_mode_ignores_blacklist(bl):
    bl.replace_source("custom", ["evil-login.xyz"])
    r = analyze("https://evil-login.xyz/", blacklist=bl, mode="heuristics")
    assert r["decided_by"] == "heuristics"


def test_blacklist_mode_without_match_is_safe(bl):
    r = analyze("http://paypal.com@192.168.1.1/secure/login", blacklist=bl, mode="blacklist")
    assert r["score"] == 0
    assert r["checks"] == []


def test_invalid_mode_raises():
    with pytest.raises(ValueError):
        analyze("https://example.com/", mode="nonsense")