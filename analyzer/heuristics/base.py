"""Format hasil rule yang dipakai semua heuristik."""
from dataclasses import dataclass


@dataclass
class RuleResult:
    name: str
    triggered: bool
    weight: int          # bobot rule ini; baru dihitung ke skor kalau triggered
    explanation: str     # alasan yang bisa dibaca user