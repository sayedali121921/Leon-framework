"""Conservative tokenizer-independent estimates used for local model budgets."""

from __future__ import annotations

import re


def count_rag_tokens(text: str) -> int:
    """Count short word groups and punctuation as a safe budget estimate."""
    return len(re.findall(r"\w{1,4}|[^\w\s]", text, flags=re.UNICODE))
