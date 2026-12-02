import csv

import pytest

from analyzer.batch import read_input, scan, summarize, write_results
from analyzer.blacklist import Blacklist
from cli import main


# ---------- reading ----------
def test_read_txt_skips_blank_and_comments(tmp_path):
    f = tmp_path / "urls.txt"
    f.write_text("# my list\nhttps://a.com/\n\n  http://b.com/x  \n", encoding="utf-8")
    assert read_input(f) == [{"url": "https://a.com/"}, {"url": "http://b.com/x"}]


def test_read_csv_with_header_label_and_bom(tmp_path):
    f = tmp_path / "data.csv"
    f.write_text("\ufeffurl,label\nhttp://a.com/x,phishing\nhttps://b.com/,legit\n",
                 encoding="utf-8")
    assert read_input(f) == [
        {"url": "http://a.com/x", "label": "phishing"},
        {"url": "https://b.com/", "label": "legit"},
    ]


def test_read_csv_header_case_and_column_order(tmp_path):
    f = tmp_path / "data.csv"
    f.write_text("id,URL\n1,http://a.com/\n2,http://b.com/\n", encoding="utf-8")
    assert [r["url"] for r in read_input(f)] == ["http://a.com/", "http://b.com/"]


def test_read_csv_without_header_uses_first_column(tmp_path):
    f = tmp_path / "data.csv"
    f.write_text("http://a.com/,x\nhttp://b.com/,y\n", encoding="utf-8")
    assert [r["url"] for r in read_input(f)] == ["http://a.com/", "http://b.com/"]


# ---------- scanning ----------
def test_scan_mixed_valid_and_invalid():
    rows = scan([
        {"url": "https://example.com/"},
        {"url": "http://paypal.com@192.168.1.1/secure/login"},
        {"url": "http://"},
    ])
    assert rows[0]["verdict"] == "Safe"
    assert rows[1]["verdict"] == "High Risk"
    assert "at_symbol" in rows[1]["triggered_rules"].split(";")
    assert rows[2]["verdict"] == ""
    assert rows[2]["error"]


def test_scan_keeps_label():
    rows = scan([{"url": "https://example.com/", "label": "legit"}])
    assert rows[0]["label"] == "legit"


def test_scan_uses_blacklist():
    bl = Blacklist(":memory:")
    bl.replace_source("custom", ["evil-login.xyz"])
    rows = scan([{"url": "http://evil-login.xyz/a"}], blacklist=bl)
    assert rows[0]["decided_by"] == "blacklist"
    assert rows[0]["score"] == 100
    bl.close()


def test_scan_calls_progress():
    calls = []
    scan([{"url": "https://a.com/"}, {"url": "https://b.com/"}],
         progress=lambda done, total: calls.append((done, total)))
    assert calls == [(1, 2), (2, 2)]


# ---------- writing ----------
def _read_back(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def test_write_results_roundtrip_with_label(tmp_path):
    rows = scan([{"url": "https://example.com/", "label": "legit"}])
    out = tmp_path / "sub" / "out.csv"
    write_results(rows, out)
    data = _read_back(out)
    assert data[0]["url"] == "https://example.com/"
    assert data[0]["label"] == "legit"
    assert data[0]["verdict"] == "Safe"
    assert list(data[0].keys())[:2] == ["url", "label"]


def test_write_results_without_label_column(tmp_path):
    out = tmp_path / "out.csv"
    write_results(scan([{"url": "https://example.com/"}]), out)
    assert "label" not in _read_back(out)[0]


def test_summarize_counts():
    rows = [{"verdict": "Safe"}, {"verdict": "Safe"},
            {"verdict": "High Risk"}, {"verdict": ""}]
    assert summarize(rows) == "Scanned 4 URLs: Safe 2, Suspicious 0, High Risk 1, Error 1"


# ---------- CLI ----------
def test_cli_batch_end_to_end(tmp_path, capsys):
    src = tmp_path / "urls.txt"
    src.write_text("https://example.com/\nhttp://paypal.com@192.168.1.1/secure/login\nhttp://\n",
                   encoding="utf-8")
    out = tmp_path / "results.csv"
    assert main(["--no-lists", "--file", str(src), "-o", str(out)]) == 0
    assert "Scanned 3 URLs" in capsys.readouterr().out
    assert len(_read_back(out)) == 3


def test_cli_batch_default_output_name(tmp_path):
    src = tmp_path / "urls.txt"
    src.write_text("https://example.com/\n", encoding="utf-8")
    assert main(["--no-lists", "--file", str(src)]) == 0
    assert (tmp_path / "urls_results.csv").exists()


def test_cli_batch_missing_file(tmp_path, capsys):
    assert main(["--no-lists", "--file", str(tmp_path / "nope.txt")]) == 2
    assert "not found" in capsys.readouterr().err


def test_cli_batch_empty_file(tmp_path, capsys):
    src = tmp_path / "empty.txt"
    src.write_text("# nothing here\n", encoding="utf-8")
    assert main(["--no-lists", "--file", str(src)]) == 2
    assert "no URLs" in capsys.readouterr().err


def test_cli_batch_refuses_to_overwrite_input(tmp_path, capsys):
    src = tmp_path / "urls.txt"
    src.write_text("https://example.com/\n", encoding="utf-8")
    assert main(["--no-lists", "--file", str(src), "-o", str(src)]) == 2
    assert src.read_text(encoding="utf-8") == "https://example.com/\n"


@pytest.mark.parametrize("argv", [
    ["--no-lists"],                                            # nothing to analyse
    ["--no-lists", "https://a.com/", "--file", "x.txt"],       # both
    ["--no-lists", "https://a.com/", "-o", "x.csv"],           # --output without --file
])
def test_cli_bad_argument_combinations(argv):
    with pytest.raises(SystemExit) as e:
        main(argv)
    assert e.value.code == 2