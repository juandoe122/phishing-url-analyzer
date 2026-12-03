from analyzer.dataset import build, read_tranco_domains, read_url_lines
from evaluate import main


def phish(n):
    return [f"http://host{i}.xyz/login" for i in range(n)]


def legit(n):
    return [f"https://legit{i}.com/" for i in range(n)]


def count(rows, label):
    return sum(r["label"] == label for r in rows)


def test_read_url_lines_skips_blank_and_comments(tmp_path):
    f = tmp_path / "u.txt"
    f.write_text("# c\nhttp://a.com/\n\n  http://b.com/  \n", encoding="utf-8")
    assert read_url_lines(f) == ["http://a.com/", "http://b.com/"]


def test_read_tranco_domains_min_rank(tmp_path):
    f = tmp_path / "top.csv"
    f.write_text("1,google.com\n10000,a.com\n10001,b.com\n10002,C.com\nbad,line\n",
                 encoding="utf-8")
    assert read_tranco_domains(f, min_rank=10001) == ["b.com", "c.com"]


def test_groups_match_what_the_blacklist_would_flag():
    known = ["http://evil.xyz/a", "http://rooty.xyz/"]
    new = ["http://evil.xyz/a", "http://evil.xyz/b",
           "http://rooty.xyz/anything", "http://other.xyz/c"]
    ds = build(new, legit(10), known_urls=known)
    groups = {r["url"]: r["group"] for r in ds["dev"] + ds["test"] if r["label"] == "phishing"}
    assert groups == {
        "http://evil.xyz/a": "repeat",            # exact URL is listed
        "http://evil.xyz/b": "new",               # deep URL: only the listed URL is blocked
        "http://rooty.xyz/anything": "repeat",    # root URL listed -> whole host blocked
        "http://other.xyz/c": "new",
    }
    assert ds["known"] == known


def test_manual_legit_urls_always_included_and_filler_fills_the_rest():
    manual = [f"https://shop{i}.example.org/cart?id={i}" for i in range(5)]
    filler = [f"https://filler{i}.com/" for i in range(1000)]
    ds = build(phish(40), manual, known_urls=["http://k.xyz/"], filler_urls=filler)
    rows = ds["dev"] + ds["test"]
    assert {r["url"] for r in rows if r["group"] == "legit_manual"} == set(manual)
    assert sum(r["group"] == "legit_domain" for r in rows) == 35
    assert count(rows, "legit") == count(rows, "phishing") == 40


def test_phishing_trimmed_when_legit_is_scarce():
    ds = build(phish(10), legit(3), known_urls=["http://k.xyz/"])
    rows = ds["dev"] + ds["test"]
    assert count(rows, "phishing") == count(rows, "legit") == 3


def test_holdout_split_when_no_known_feed():
    ds = build(phish(10), legit(20))
    pool = [r["url"] for r in ds["dev"] + ds["test"] if r["label"] == "phishing"]
    assert len(ds["known"]) == 5
    assert len(pool) == 5
    assert not set(pool) & set(ds["known"])


def test_max_per_host():
    urls = [f"http://same.xyz/p{i}" for i in range(10)]
    ds = build(urls, legit(10), known_urls=["http://k.xyz/"], max_per_host=3)
    assert count(ds["dev"] + ds["test"], "phishing") == 3


def test_classes_balanced_and_dev_test_disjoint():
    ds = build(phish(40), legit(100), known_urls=["http://k.xyz/"])
    rows = ds["dev"] + ds["test"]
    assert count(rows, "phishing") == count(rows, "legit") == 40
    assert not {r["url"] for r in ds["dev"]} & {r["url"] for r in ds["test"]}


def test_build_is_deterministic():
    a = build(phish(30), legit(50), known_urls=["http://k.xyz/"])
    b = build(phish(30), legit(50), known_urls=["http://k.xyz/"])
    assert a == b


def test_evaluate_cli_end_to_end(tmp_path, capsys):
    data = tmp_path / "test.csv"
    data.write_text(
        "url,label,group\n"
        "http://paypal.com@192.168.1.1/secure/login,phishing,new\n"
        "http://evil-login.xyz/verify,phishing,repeat\n"
        "https://example.com/,legit,legit\n",
        encoding="utf-8",
    )
    known = tmp_path / "known.txt"
    known.write_text("http://evil-login.xyz/verify\n", encoding="utf-8")
    out = tmp_path / "scores.csv"

    assert main(["--data", str(data), "--known", str(known), "--output", str(out)]) == 0
    text = capsys.readouterr().out
    for mode in ("blacklist", "heuristics", "combined"):
        assert mode in text
    assert len(out.read_text(encoding="utf-8-sig").strip().splitlines()) == 4   # header + 3


def test_evaluate_cli_missing_file(tmp_path, capsys):
    known = tmp_path / "known.txt"
    known.write_text("http://a.com/\n", encoding="utf-8")
    assert main(["--data", str(tmp_path / "nope.csv"), "--known", str(known)]) == 2
    assert "not found" in capsys.readouterr().err