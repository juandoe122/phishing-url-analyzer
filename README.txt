PHISHING URL RISK ANALYZER
Network Security course project
Group members: Muhammad Dani Rafly Pulungan, Oren Atobrhan

======================================================================================
1. WHAT IT IS
======================================================================================

A small tool that scores how risky a URL looks and explains why. It combines:

  - a BLACKLIST of known phishing URLs (OpenPhish feed, plus a custom list),
  - an ALLOWLIST of trusted domains, and
  - 13 weighted HEURISTIC RULES (for example: "@" in the URL, an IP address as host,
    a brand name on the wrong domain, too many hyphens, plain HTTP).

The result is a risk score from 0 to 100 and a verdict:

    0 - 19    Safe
    20 - 69   Suspicious
    70 - 100  High Risk

The tool only reads the URL text. It never opens the page, so it is safe to use on live
phishing links. A "Safe" verdict does NOT prove that a link is safe.

======================================================================================
2. REQUIREMENTS
======================================================================================

  - Python 3.10 or newer (developed and tested on Python 3.14, Windows)
  - Internet access only to install the packages (and for the optional feed download)

======================================================================================
3. INSTALLATION (Windows, PowerShell or CMD)
======================================================================================

Open a terminal in the unzipped folder (the one that contains cli.py), then run:

    python -m venv venv
    venv\Scripts\activate
    pip install -r requirements.txt
    pytest

All tests should pass. One test is marked "xfailed" on purpose: it documents a known
limitation (misspelled brand names are not detected), so "1 xfailed" is expected.

If PowerShell refuses to activate the environment, run this once and try again:

    Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

On macOS/Linux, use "source venv/bin/activate" instead of the activate line above.

======================================================================================
4. QUICK START (command line)
======================================================================================

Put the URL in quotes.

    python cli.py "https://www.paypal.com/signin"
    python cli.py "http://paypal.com.secure-login.xyz/verify/account"
    python cli.py "http://paypal.com@192.168.1.1/secure/login" --verbose

Expected results:

    1st URL  SAFE         (domain is on the allowlist, rules are skipped)
    2nd URL  SUSPICIOUS   score 60 (fake brand domain, keywords, cheap TLD, plain HTTP)
    3rd URL  HIGH RISK    score 75 ("@" trick, IP address host, keywords, plain HTTP)

Useful options:

    --verbose        show every rule, including the ones that did not trigger
    --json           print the full report as JSON
    --no-lists       ignore the blacklist and allowlist (rules only)
    --mode MODE      combined (default), blacklist or heuristics (used for evaluation)

======================================================================================
5. WEB INTERFACE
======================================================================================

    flask --app app run

Then open http://127.0.0.1:5000 in a browser, paste a URL and press "Analyze".
Stop the server with Ctrl+C. It is a local development server, not a public service.

A JSON endpoint is also available: POST /api/analyze with the body {"url": "..."}.

======================================================================================
6. BATCH SCAN
======================================================================================

Scan many URLs from a .txt file (one URL per line) or a .csv file with a "url" column:

    python cli.py --file data\sample_urls.csv -o results\sample_results.csv

The output CSV contains the score, verdict, deciding component and triggered rules for
every URL.

======================================================================================
7. OPTIONAL: DOWNLOAD THE PHISHING BLACKLIST
======================================================================================

The zip does not contain feed data (the feed providers' terms do not allow us to
redistribute it). Without it, only the custom list and the 13 rules are active. To
download the OpenPhish feed (needs internet; free for non-commercial use):

    python update_feeds.py --skip-phishtank

URLs found in the feed are then reported as HIGH RISK (100), with the source named.
Never open URLs from a phishing feed in a browser. Pasting them into this tool is safe.

======================================================================================
8. HOW IT DECIDES
======================================================================================

    URL -> normalise -> blacklist -> allowlist -> 13 heuristic rules -> score -> report

  1. A blacklist match gives HIGH RISK (100) immediately.
  2. Otherwise a trusted (allowlisted) domain gives SAFE (0).
  3. Otherwise all 13 rules run and the weights of the triggered rules are added up
     (maximum 100).

The 13 rules: at_symbol, ip_host, brand_impersonation, suspicious_keywords,
many_subdomains, punycode, url_shortener, many_hyphens, suspicious_tld, no_https,
non_standard_port, embedded_url, long_url.

======================================================================================
9. EVALUATION IN SHORT
======================================================================================

We tested on phishing URLs from a newer OpenPhish snapshot against a blacklist built
from an older snapshot, plus legitimate URLs (299 test URLs: 149 phishing, 150 legitimate;
threshold: score >= 20, allowlist disabled).

    Blacklist only    caught 0 of 149 new phishing URLs (they were not listed yet)
    Heuristics only   precision 0.978, recall 0.295, false-positive rate 0.007
    Combined          same as heuristics here (no test URL was on the blacklist)

In short: the rules are conservative. They are usually right when they flag a URL, but they
miss about 70% of the new phishing URLs, mostly pages on free hosting platforms whose URL
shows no warning sign. Details, method and limitations are in the project report.

======================================================================================
10. LIMITATIONS
======================================================================================

  - Only the URL text is analysed; page content is never checked.
  - Misspelled brands and unusual IP formats are not detected.
  - A blacklist hit is trusted completely, so a wrong blacklist entry shows as High Risk.
  - The evaluation data is small and the legitimate set is partly artificial.
  - Educational project: not a replacement for real security products.

======================================================================================
11. FILES
======================================================================================

    cli.py              command-line interface (single URL and batch)
    app.py              Flask web interface and JSON endpoint
    update_feeds.py     download the phishing feed into data/phishing.db
    build_dataset.py    build the evaluation dataset (needs feed snapshots)
    evaluate.py         evaluate blacklist-only, heuristics-only and combined modes
    analyzer/           the analysis code (normaliser, 13 rules, scoring, blacklist ...)
    templates/          web page template
    tests/              automated tests (run with: pytest)
    data/               allowlist.txt, custom_blacklist.txt, sample_urls.csv
    docs/               summary of the final evaluation results
    requirements.txt    Python packages
