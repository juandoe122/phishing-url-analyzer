from analyzer.normalizer import NormalizedURL

from .base import RuleResult


def ip_host(n: NormalizedURL) -> RuleResult:
    return RuleResult(
        name="ip_host",
        triggered=n.is_ip,
        weight=25,
        explanation=(
            f"Host berupa alamat IP ({n.host}), bukan nama domain; situs resmi "
            "hampir tidak pernah begini."
            if n.is_ip else "Host berupa nama domain."
        ),
    )