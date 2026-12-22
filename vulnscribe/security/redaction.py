"""Best-effort masking of recognized sensitive evidence, not secret detection."""

import re

_HEADER = re.compile(
    r"(?im)^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)[ \t]*:)[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*"
)
_ASSIGNMENT = re.compile(
    r"""(?i)(\b(?:password|passwd|api[_-]?key|access[_-]?token|secret)\b["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)"""
)


def redact_evidence(text: str) -> str:
    text = _HEADER.sub(r"\1 [REDACTED]", text)
    return _ASSIGNMENT.sub(r"\1[REDACTED]", text)
