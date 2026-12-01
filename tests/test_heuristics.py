from analyzer.heuristics import ALL_RULES, run_rules
from analyzer.heuristics.host import ip_host
from analyzer.heuristics.lexical import at_symbol, long_url, suspicious_keywords
from analyzer.heuristics.structural import no_https
from analyzer.normalizer import normalize


def test_long_url_triggered():
    assert long_url(normalize("http://example.com/" + "a" * 80)).triggered


def test_long_url_not_triggered():
    assert not long_url(normalize("https://example.com/about")).triggered


def test_at_symbol_triggered():
    r = at_symbol(normalize("http://paypal.com@evil.com/login"))
    assert r.triggered
    assert "evil.com" in r.explanation


def test_at_symbol_not_triggered():
    assert not at_symbol(normalize("https://example.com/")).triggered


def test_keywords_triggered():
    n = normalize("http://secure-login.example.com/verify/account")
    assert suspicious_keywords(n).triggered


def test_single_keyword_not_triggered():
    assert not suspicious_keywords(normalize("https://example.com/login")).triggered


def test_keywords_not_triggered():
    assert not suspicious_keywords(normalize("https://example.com/about")).triggered


def test_ip_host_triggered():
    assert ip_host(normalize("http://192.168.1.1/login")).triggered


def test_ip_host_not_triggered():
    assert not ip_host(normalize("https://example.com/")).triggered


def test_no_https_triggered():
    assert no_https(normalize("http://example.com/")).triggered


def test_https_not_triggered():
    assert not no_https(normalize("https://example.com/")).triggered


def test_no_scheme_not_punished():
    assert not no_https(normalize("example.com")).triggered


def test_run_rules_returns_one_result_per_rule():
    results = run_rules(normalize("http://example.com/"))
    assert len(results) == len(ALL_RULES)
    assert all(r.name and r.explanation for r in results)