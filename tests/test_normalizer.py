import pytest
from analyzer.normalizer import InvalidURLError, normalize


def test_lowercase_host_but_keep_path_case():
    n = normalize("HTTP://WWW.Example.COM/Path")
    assert n.scheme == "http"
    assert n.host == "www.example.com"
    assert n.path == "/Path"


def test_adds_scheme_when_missing():
    n = normalize("example.com/login")
    assert n.had_scheme is False
    assert n.scheme == "http"
    assert n.host == "example.com"


def test_strips_trailing_dot_in_host():
    assert normalize("http://example.com./").host == "example.com"


def test_percent_decoding():
    assert normalize("http://example.com/%61bc").path == "/abc"


def test_double_encoding():
    assert normalize("http://example.com/%2561").path == "/a"


def test_port():
    assert normalize("http://example.com:8080/").port == 8080


def test_userinfo_trick():
    n = normalize("http://paypal.com@evil.com/login")
    assert n.host == "evil.com"
    assert n.username == "paypal.com"
    assert n.registered_domain == "evil.com"


def test_brand_in_subdomain():
    n = normalize("http://paypal.com.secure-login.xyz/")
    assert n.subdomain == "paypal.com"
    assert n.domain == "secure-login"
    assert n.suffix == "xyz"
    assert n.registered_domain == "secure-login.xyz"


def test_ip_host():
    n = normalize("http://192.168.1.1/login")
    assert n.is_ip is True
    assert n.host == "192.168.1.1"


def test_punycode():
    n = normalize("http://münchen.de")
    assert n.host == "xn--mnchen-3ya.de"
    assert n.is_idn is True


@pytest.mark.parametrize("bad", ["", "   ", "http://"])
def test_invalid_urls(bad):
    with pytest.raises(InvalidURLError):
        normalize(bad)