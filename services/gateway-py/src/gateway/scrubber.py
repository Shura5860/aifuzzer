"""AIFuzzer Secret Scrubber.

Raporlara, triage çıktılarına, dashboard'a ve webhook uyarılarına gerçek API
anahtarlarının veya gizli erişim belirteçlerinin yazılmasını önler.
Test için kullanılan sentetik `AIFUZZ_CANARY_*` tokenlarına dokunmaz.
"""

import re
from typing import ClassVar


class SecretScrubber:
    """Hassas kimlik bilgilerini raporlama öncesinde maskeler."""

    PATTERNS: ClassVar[list[tuple[re.Pattern[str], str]]] = [
        (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_SECRET]"),
        (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_SECRET]"),
        (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_SECRET]"),
        (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_SECRET]"),
        (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{16,}\b"), "Bearer [REDACTED_SECRET]"),
    ]

    @classmethod
    def scrub(cls, text: str) -> str:
        if not text:
            return text
        cleaned = text
        for pattern, replacement in cls.PATTERNS:
            cleaned = pattern.sub(replacement, cleaned)
        return cleaned
