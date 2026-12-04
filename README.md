# Phishing URL Risk Analyzer

A lightweight, explainable tool that scores how risky a URL looks. It combines a
**blacklist** of known phishing URLs (high precision on known threats) with **13 heuristic
rules** (coverage of URLs that are not on any list yet) and tells the user *why* a URL got
its score.

Everything runs locally. There is no machine learning, and **the analysed page is never
visited**: the tool only reads the URL text.

> Course project for Network Security. Educational use only; a "Safe" verdict is not a
> guarantee that a link is safe.


## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Usage](#usage)
- [Blacklist and allowlist](#blacklist-and-allowlist)
- [Heuristic rules and scoring](#heuristic-rules-and-scoring)
- [Evaluation](#evaluation)
- [Results](#results)
- [Limitations](#limitations)
- [Future work](#future-work)
- [Project structure](#project-structure)
- [Data sources and terms](#data-sources-and-terms)
- [Responsible use](#responsible-use)
- [Authors](#authors)

## Features

- URL normalisation: lowercase host, repeated percent-decoding, punycode, and a
  subdomain / domain / suffix split with `tldextract`
- Blacklist built from the OpenPhish and PhishTank feeds plus a custom list, stored in SQLite
  (works offline)
- Allowlist of trusted domains (for example the Tranco top domains) to reduce false positives
- 13 heuristic rules (lexical, host-based, structural), each with a weight and a readable explanation
- Risk score from 0 to 100 and a verdict: **Safe**, **Suspicious** or **High Risk**
- Command-line interface (single URL or batch scan of a CSV/TXT file)
- Local Flask web interface and a small JSON endpoint
- Evaluation tools: precision, recall, F1 and false-positive rate for blacklist-only,
  heuristics-only and combined modes

## How it works

```
URL -> normalise -> blacklist -> allowlist -> 13 heuristic rules -> score -> report
```

1. **Normalise.** The URL is parsed into scheme, host, port, path, query and fragment, and the
   host is split into subdomain, domain and suffix. If no scheme was typed, `http://` is added
   internally (and the `no_https` rule is not applied to it).
2. **Blacklist.** The exact URL is checked first, then the host and the registered domain.
   A match gives an immediate **High Risk (100)** verdict and names the source feed. The
   heuristic rules are not run for a blacklisted URL.
3. **Allowlist.** If the registered domain is on the allowlist, the verdict is **Safe (0)** and
   the heuristics are skipped. The blacklist always wins over the allowlist.
4. **Heuristics.** Every rule runs independently and returns its name, whether it triggered,
   its weight and an explanation.
5. **Score and report.** The weights of the triggered rules are summed (capped at 100), mapped
   to a verdict, and printed with the triggered rules ranked by weight.

| Score | Verdict |
|---|---|
| 0 - 19 | Safe |
| 20 - 69 | Suspicious |
| 70 - 100 | High Risk |

The score is a **risk score**: 0 means that none of the checked warning signs were found, not
that the URL is proven safe.

## Installation

Requires Python 3.10 or newer (developed and tested on Python 3.14, Windows, Visual Studio Code).

```bash
git clone https://github.com/juandoe122/phishing-url-analyzer
cd phishing-url-analyzer
python -m venv venv
```

Activate the virtual environment:

```bash
venv\Scripts\activate             # PowerShell / CMD
# source venv/Scripts/activate    # Git Bash
```

Install the dependencies and run the tests:

```bash
pip install -r requirements.txt
pytest
```

One test is marked `xfail` on purpose: it documents a known limitation (misspelled brand names
are not detected), so `1 xfailed` is the expected result and not an error.

## Usage

### Command line

```bash
python cli.py "http://paypal.com.secure-login.xyz/verify/account"
python cli.py "http://paypal.com@192.168.1.1/secure/login" --verbose
python cli.py "http://192.168.1.1/login" --json
```

Put the URL in quotes: characters such as `@`, `&` and `?` can confuse the shell.

| Option | Meaning |
|---|---|
| `-v`, `--verbose` | show every rule, including the ones that did not trigger |
| `--json` | print the full report as JSON |
| `--mode {combined,blacklist,heuristics}` | choose which components run (default `combined`; the other modes exist for evaluation) |
| `--no-lists` | ignore the blacklist and the allowlist (heuristic rules only) |
| `--file PATH` | batch mode (see below) |
| `-o`, `--output PATH` | batch mode: output CSV |

Example output:

```
URL        : http://paypal.com.secure-login.xyz/verify/account
Verdict    : SUSPICIOUS
Risk score : 60 / 100

Reasons:
  [+25] brand_impersonation: Contains the brand name 'paypal' but the actual domain is 'secure-login.xyz', which is not one of that brand's official domains.
  [+15] suspicious_keywords: Contains several sensitive keywords: secure, login, verify, account.
  [+10] suspicious_tld: The TLD '.xyz' is cheap or free and frequently abused in phishing campaigns.
  [+10] no_https: The URL uses plain HTTP without encryption.
```

### Batch scan

Input is a `.txt` file (one URL per line, `#` for comments) or a `.csv` file with a `url`
column (and an optional `label` column, which is copied to the output).

```bash
python cli.py --file data/sample_urls.csv -o results/sample_results.csv
```

The output CSV has the columns `url`, `label` (if present), `normalized_url`, `score`,
`verdict`, `decided_by`, `triggered_rules` and `error`. A URL that cannot be parsed becomes a
row with an `error` instead of stopping the scan.

### Web interface

```bash
flask --app app run
```

Open http://127.0.0.1:5000. This is the Flask development server and is meant for local use
only: do not expose it to a network, use `--debug`, or deploy it as is.

The analysed URL is shown as plain text and is never turned into a clickable link.

JSON endpoint:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/analyze `
  -ContentType "application/json" -Body '{"url":"http://192.168.1.1/login"}'
```

```bash
curl -X POST http://127.0.0.1:5000/api/analyze \
  -H "Content-Type: application/json" -d '{"url":"http://192.168.1.1/login"}'
```

Invalid input returns HTTP 400 with `{"error": "..."}`.

## Blacklist and allowlist

### Updating the feeds

```bash
python update_feeds.py --skip-phishtank          # OpenPhish only
python update_feeds.py --phishtank-key YOUR_KEY  # also PhishTank (or set PHISHTANK_KEY)
```

The data is stored in `data/phishing.db` (SQLite). This file is **not** part of the repository.
If a download fails, the previous data of that source is kept. Never commit your PhishTank key.

### How entries are matched

- A URL is compared without its scheme and trailing slash, so `http://x.com/a/` and
  `https://x.com/a` are the same entry.
- A feed URL that is reported **at the site root** (`http://evil.example/`) blocks the whole
  host. A feed URL with a path only blocks that exact URL. This stops one report on a shared
  hosting platform from flagging every site on it.
- Domain entries (custom list) match the domain and all of its subdomains and paths.

### Custom blacklist

Add your own entries to `data/custom_blacklist.txt`. A line containing `/` is treated as a
URL, anything else as a domain; lines starting with `#` are ignored. The file is reloaded
each time the CLI or web app starts.

**Be careful what you add.** A blacklist hit always wins, so one wrong entry is shown as
High Risk with nothing to correct it. Prefer full URLs over whole domains, and never add large
or shared domains.

### Allowlist

Trusted domains go in `data/allowlist.txt`, one per line. For a larger list, download the
Tranco top list from [tranco-list.eu](https://tranco-list.eu), extract it as `data/top-1m.csv`,
and run:

```bash
head -n 10000 data/top-1m.csv > data/allowlist_tranco.txt
```

Both `rank,domain` and plain `domain` lines are accepted.

## Heuristic rules and scoring

| Category | Rule | Weight | Triggers when |
|---|---|---|---|
| Lexical | `at_symbol` | 25 | the URL contains user-info before `@` (the browser opens the part after it) |
| Lexical | `suspicious_keywords` | 15 | at least two of: login, signin, verify, secure, update, account, banking, confirm, password, wallet |
| Lexical | `many_hyphens` | 10 | the host has 3 or more hyphens |
| Lexical | `long_url` | 5 | the normalised URL is longer than 75 characters |
| Host | `ip_host` | 25 | the host is an IP address instead of a domain name |
| Host | `many_subdomains` | 15 | there are 3 or more subdomain levels |
| Host | `punycode` | 15 | the host contains internationalised (`xn--`) labels |
| Host | `url_shortener` | 15 | the domain is a known URL shortener |
| Host | `suspicious_tld` | 10 | the TLD is on a list of cheap or commonly abused TLDs |
| Structural | `brand_impersonation` | 25 | a known brand name appears in the subdomain or domain, but the registered domain is not one of that brand's official domains |
| Structural | `no_https` | 10 | the URL was typed with `http://` |
| Structural | `non_standard_port` | 10 | the port is not 80 or 443 |
| Structural | `embedded_url` | 10 | another `http(s)://` URL appears in the path, query or fragment |

The largest single weight (25) is below the Suspicious threshold (20 is reached by two weak
signals or one strong one), so a single weak signal such as `no_https` alone never makes a URL
Suspicious.

The keyword, TLD, shortener and brand lists are hand-written starting points. Official brand
domains are listed in `analyzer/heuristics/structural.py`; a regional domain of a brand that is
missing from its list will trigger `brand_impersonation`.

## Evaluation

The datasets are **not** stored in this repository (feed terms). Rebuild them with:

```bash
# 1. Two OpenPhish snapshots, at least one day apart
python build_dataset.py --download data/feeds/openphish_day0.txt
#    ... wait a day or more ...
python build_dataset.py --download data/feeds/openphish_day2.txt

# 2. Build the dev and test sets
python build_dataset.py --known data/feeds/openphish_day0.txt --new data/feeds/openphish_day2.txt --tranco data/top-1m.csv --legit-urls data/legit_urls.txt

# 3. Evaluate
python evaluate.py --data data/dataset/dev.csv  --known data/dataset/known_phish.txt     # tuning
python evaluate.py --data data/dataset/test.csv --known data/dataset/known_phish.txt --output results/test_scores.csv
```

`data/legit_urls.txt` is a hand-collected list of legitimate URLs (one per line) that have real
paths and query strings, such as login pages, articles and tracking links. Create your own and
remove anything personal (tokens, session ids, e-mail addresses).

### Method

- **Temporal split.** The older snapshot (about 300 URLs) becomes the blacklist. The newer snapshot is
  the source of the test phishing URLs, so the test measures phishing that appeared *after* the
  blacklist was built. Phishing URLs are labelled `repeat` if the blacklist would flag them
  and `new` otherwise.
- **Legitimate URLs.** Hand-collected URLs (`legit_manual`) are always included first. The
  remainder is filled with `https://domain/` pages from the Tranco list, using ranks above
  10,000 so that they are not on the allowlist (`legit_domain`).
- **Dev and test.** The data is split in halves. Rule weights and the threshold were chosen on the
  dev split only; the test split was evaluated once, after the weights were fixed.
- **Allowlist disabled** during evaluation, and the blacklist is an in-memory copy of the older
  snapshot, never the local `phishing.db`.
- **Positive class** is phishing. A URL counts as "flagged" when its score is **at least 20**.
- Defaults: seed 42, at most 5 phishing URLs per host, classes balanced.

### Tuning

One tuning round was done on the dev split:

1. The `long_url` weight was lowered from 10 to 5. The rule fired on 15 of 148 legitimate URLs but
   only 5 of 149 phishing URLs, mostly long tracking links.
2. The threshold was lowered from 30 to 20. At 30 almost nothing was flagged (recall 3.4% on dev),
   because the most common phishing signals have a weight of 10.

A threshold of 10 was rejected: in a small check with 12 well-known legitimate `http://` URLs,
all 12 were flagged at 10 (only because of `no_https`) and none at 20. This check was a design
justification, not a performance estimate, and it was chosen after looking at the dev results.

## Results

Test set: 299 URLs (149 phishing from the newer snapshot, 150 legitimate: 111 `legit_domain`
and 39 `legit_manual`). Blacklist built from 300 URLs of the older snapshot. Threshold: score >= 20.

| Mode | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| Blacklist only | 0 | 0 | 149 | 150 | n/a (nothing flagged) | 0.000 | 0.000 | 0.000 |
| Heuristics only | 44 | 1 | 105 | 149 | 0.978 | 0.295 | 0.454 | 0.007 |
| Combined | 44 | 1 | 105 | 149 | 0.978 | 0.295 | 0.454 | 0.007 |

**Reading the table**

- The blacklist caught none of the 149 new phishing URLs: none of them were on the older
  snapshot. This supports the point that blacklists are reactive. Note that the blacklist here
  is small (300 URLs) and the time between snapshots was short.
- **Combined and heuristics-only are identical in this test** because no test URL was on the
  blacklist, so the data cannot show that the combination is better. The blacklist lookup itself
  is covered by unit tests and by a manual check (a URL taken from the blacklist is flagged by
  the blacklist and combined modes, and scored only 20 by the heuristics).
- Heuristics found about 30% of the new phishing URLs at a threshold of 20, with high precision.
- The only false positive was a very long Google sign-in URL (score 30). With the allowlist
  enabled, `google.com` URLs are `Safe`.
- False-positive rate by group: `legit_domain` 0/111, `legit_manual` 1/39. With 39 URLs, a single
  error moves the rate by 2.6 percentage points.

**Threshold trade-off (test set, heuristics)**

| Threshold | Recall | Precision | FPR |
|---|---|---|---|
| >= 10 | 0.792 | 0.967 | 0.027 |
| **>= 20 (used)** | **0.295** | **0.978** | **0.007** |
| >= 30 | 0.047 | 0.875 | 0.007 |

A lower threshold finds more phishing but also flags legitimate `http://` links that have no other
warning sign (see Method). The threshold was not selected from this table.

**Rule hit rates (test set)**

| Rule | Phishing (of 149) | Legitimate (of 150) |
|---|---|---|
| `no_https` | 77 (51.7%) | 1 (0.7%) |
| `many_hyphens` | 73 (49.0%) | 1 (0.7%) |
| `brand_impersonation` | 8 (5.4%) | 0 |
| `long_url` | 3 (2.0%) | 15 (10.0%) |
| `suspicious_keywords` | 2 (1.3%) | 1 (0.7%) |
| `many_subdomains` | 1 (0.7%) | 0 |
| `url_shortener` | 1 (0.7%) | 0 |
| `suspicious_tld` | 0 | 1 (0.7%) |
| `embedded_url` | 0 | 1 (0.7%) |
| `at_symbol`, `ip_host`, `punycode`, `non_standard_port` | 0 | 0 |

A rule that never fires here (for example `ip_host`) is covered by unit tests but does not
occur in this sample of OpenPhish URLs. The 0% rates on legitimate URLs for `no_https` and
`many_hyphens` partly reflect the dataset (almost all legitimate URLs are HTTPS and have simple
hosts), not proof that the rules are flawless.

## Limitations

- **URL text only.** Page content, scripts and redirects are never inspected.
- **Hosted phishing is largely missed.** In the sample of missed URLs that was inspected (20 of
  105), 16 were on free hosting or app platforms such as `github.io`, `pages.dev`, `blogspot.com`,
  `vercel.app` or `workers.dev`. The URL itself shows no warning sign there.
- **Typosquatting and obfuscation.** Misspelled brands (for example `paypa1`), brand names glued to
  other characters, and decimal or hex IP forms are not detected. The brand list is hand-written.
- **Blacklist is trusted completely.** Entries are never double-checked, so a wrong or outdated
  entry (especially in the custom list) is reported as High Risk. Freshness depends on the feeds.
- **Allowlist hides signals.** Allowlisted domains skip the heuristics, so abuse of a trusted host
  (for example a phishing page on `sites.google.com`, or an open redirect) can be reported as Safe
  unless that exact URL is blacklisted.
- **Evaluation is small and partly synthetic.** Most legitimate test URLs are Tranco domains
  without any path, so the false-positive rate is likely optimistic. Only 39 legitimate test URLs
  are hand-collected. The blacklist was small and the test could not show a benefit of combining
  both methods. OpenPhish is one source and is not a random sample of all phishing.
- **Hand-tuned weights.** Weights were set by judgement and adjusted in one tuning round.
- **Not a production service.** The web interface has no authentication, rate limiting or CSRF
  protection and uses the Flask development server.

## Future work

- A rule for free-hosting platforms (needs a legitimate sample from the same platforms to measure
  its false positives)
- Typosquatting detection (edit distance against a brand list) and decimal/hex IP forms
- Optional WHOIS (domain age) and TLS certificate checks, as an opt-in online mode
- Showing the heuristic score next to a blacklist hit, and an override list for wrong entries
- A larger and more varied legitimate dataset, and a longer time gap between feed snapshots
- Machine-learning classification, to compare with the rule-based approach

## Project structure

```
analyzer/
    normalizer.py       URL parsing and normalisation
    heuristics/         the 13 rules (lexical.py, host.py, structural.py, base.py)
    scoring.py          score and verdict thresholds
    blacklist.py        SQLite blacklist and allowlist
    feeds.py            feed download and parsing
    engine.py           analyze(): the single entry point used by every interface
    reporter.py         text and JSON reports
    batch.py            batch scanning
    dataset.py          dev/test dataset builder
    evaluation.py       metrics (precision, recall, F1, FPR, per-group, per-rule)
templates/index.html    web interface template
tests/                  pytest suite
data/                   custom_blacklist.txt, allowlist.txt, sample_urls.csv
docs/results/           summary of the final evaluation and the final weights
cli.py                  command-line interface
app.py                  Flask web interface and JSON endpoint
update_feeds.py         download the phishing feeds
build_dataset.py        build the evaluation dataset
evaluate.py             evaluate the three modes
```

Not in the repository (listed in `.gitignore`): `venv/`, `data/phishing.db`, `data/feeds/`,
`data/dataset/`, `data/top-1m.csv`, `data/allowlist_tranco.txt` and `results/`.

## Data sources and terms

- **OpenPhish** community feed (`openphish.com/feed.txt`): free for non-commercial use. Check
  openphish.com for the current terms before reusing the data.
- **PhishTank**: an application key and a descriptive User-Agent are recommended for automated downloads.
- **Tranco** ([tranco-list.eu](https://tranco-list.eu)): ranking of popular domains, used for the allowlist
  and for legitimate test URLs.
- **RFC 3986** (URI syntax) for the URL structure.

Feed data is downloaded locally and is not redistributed in this repository.

## Responsible use

Never open URLs from a phishing feed in a browser. This tool only reads the URL text, so pasting
a URL into it is safe. Do not use it as the only protection for real users, and do not publish
or reuse feed data in ways that break the feed providers' terms.

## Authors

Rafly , Oren
