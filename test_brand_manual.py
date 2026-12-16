
from analyzer.normalizer import normalize
from analyzer.heuristics.structural import brand_impersonation

test_urls = [
    "https://paypalsecurelogin.com",
    "https://paypal-secure-login.com",
    "https://securepaypal-login.com",
    "https://paypal.com",
    "https://github.com",
]

for url in test_urls:
    result = brand_impersonation(normalize(url))

    print(f"\nURL: {url}")
    print(f"Triggered: {result.triggered}")
    print(f"Explanation: {result.explanation}")
