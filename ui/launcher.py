"""Start the Streamlit UI with a loopback-only listener."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


def main() -> Any:
    try:
        from streamlit.web import cli as stcli
    except ImportError as exc:
        raise RuntimeError("UI support requires `pip install .[ui]`") from exc

    app_path = Path(__file__).with_name("app.py").resolve()
    sys.argv = ["streamlit", "run", str(app_path), "--server.address=127.0.0.1"]
    return stcli.main()
