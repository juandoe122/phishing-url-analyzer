import json

import pytest

from analyzer.engine import analyze
from analyzer.normalizer import InvalidURLError
from cli import main
from analyzer.heuristics import ALL_RULES


def test_clean_url_is_safe():
    report = analyze("https://example.com/")
    assert report["score"] == 0
    assert report["verdict"] == "Safe"
    assert report["reasons"] == []


def test_bad_url_is_high_risk():
    # at_symbol 25 + ip_host 25 + keywords 15 + no_https 10 = 75
    report = analyze("http://paypal.com@192.168.1.1/secure/login")
    assert report["score"] == 75
    assert report["verdict"] == "High Risk"


def test_reasons_sorted_by_weight_desc():
    weights = [r["weight"] for r in analyze("http://paypal.com@192.168.1.1/secure/login")["reasons"]]
    assert weights == sorted(weights, reverse=True)


def test_checks_contain_all_rules():
    report = analyze("https://example.com/")
    assert len(report["checks"]) == len(ALL_RULES)


def test_invalid_url_raises():
    with pytest.raises(InvalidURLError):
        analyze("")


def test_cli_text_output(capsys):
    assert main(["--no-lists", "https://example.com/"]) == 0
    assert "SAFE" in capsys.readouterr().out

def test_cli_json_output(capsys):
    assert main(["--no-lists", "--json", "http://192.168.1.1/login"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "score" in data and "verdict" in data


def test_cli_invalid_url_returns_2(capsys):
    assert main(["--no-lists", ""]) == 2
    assert "Error" in capsys.readouterr().err