import pytest

from analyzer.blacklist import Blacklist
from analyzer.evaluation import (
    Confusion, Scored, confusion_at, load_dataset, recall_by_group,
    rule_stats, score_items, sweep,fpr_by_group
)


def S(label, score, group="", rules=()):
    return Scored(url="http://x/", label=label, group=group or label,
                  score=score, rules=list(rules), decided_by="heuristics")


def test_metrics():
    c = Confusion(tp=8, fp=2, fn=2, tn=8)
    assert c.precision == pytest.approx(0.8)
    assert c.recall == pytest.approx(0.8)
    assert c.f1 == pytest.approx(0.8)
    assert c.fpr == pytest.approx(0.2)
    assert c.accuracy == pytest.approx(0.8)


def test_zero_division_gives_zero():
    c = Confusion()
    assert c.precision == c.recall == c.f1 == c.fpr == c.accuracy == 0.0


def test_confusion_at_threshold_boundary():
    scored = [S("phishing", 30), S("phishing", 29), S("legit", 30), S("legit", 0)]
    c = confusion_at(scored, 30)
    assert (c.tp, c.fn, c.fp, c.tn) == (1, 1, 1, 1)


def test_sweep():
    scored = [S("phishing", 30), S("phishing", 29), S("legit", 0)]
    sw = sweep(scored, (10, 50))
    assert set(sw) == {10, 50}
    assert sw[10].tp == 2
    assert sw[50].tp == 0


def test_recall_by_group():
    scored = [S("phishing", 100, "repeat"), S("phishing", 100, "repeat"),
              S("phishing", 0, "new"), S("legit", 0)]
    assert recall_by_group(scored, 30) == {"repeat": (2, 2), "new": (0, 1)}


def test_rule_stats_counts_and_includes_unused_rules():
    scored = [S("phishing", 10, rules=["many_hyphens"]),
              S("legit", 10, rules=["many_hyphens", "blacklist_match"]),
              S("legit", 0)]
    stats = rule_stats(scored, ["many_hyphens", "at_symbol"])
    assert stats == {"many_hyphens": {"phishing": 1, "legit": 1},
                     "at_symbol": {"phishing": 0, "legit": 0}}


def test_score_items_modes_and_invalid_urls():
    bl = Blacklist(":memory:")
    bl.replace_source("known", ["http://evil-login.xyz/verify"])
    items = [
        {"url": "http://evil-login.xyz/verify", "label": "phishing", "group": "repeat"},
        {"url": "http://", "label": "legit", "group": "legit"},
    ]
    scored, errors = score_items(items, "combined", bl)
    assert errors == 1
    assert len(scored) == 1
    assert scored[0].score == 100
    assert scored[0].decided_by == "blacklist"

    scored_h, _ = score_items(items[:1], "heuristics", bl)
    assert scored_h[0].decided_by == "heuristics"
    assert scored_h[0].score < 100
    bl.close()


def test_load_dataset_default_group_and_bad_label(tmp_path):
    ok = tmp_path / "ok.csv"
    ok.write_text("url,label\nhttp://a.com/,phishing\nhttps://b.com/,LEGIT\n", encoding="utf-8")
    items = load_dataset(ok)
    assert items[0] == {"url": "http://a.com/", "label": "phishing", "group": "phishing"}
    assert items[1]["label"] == "legit"

    bad = tmp_path / "bad.csv"
    bad.write_text("url,label\nhttp://a.com/,malware\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_dataset(bad)

def test_fpr_by_group():
    scored = [S("legit", 40, "legit_manual"), S("legit", 0, "legit_manual"),
              S("legit", 0, "legit_domain"), S("phishing", 90)]
    assert fpr_by_group(scored, 30) == {"legit_manual": (1, 2), "legit_domain": (0, 1)}