"""Deliberately regenerate checked-in prompt snapshots after reviewing template edits."""

from __future__ import annotations

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from framework.prompts import prompt_template_names, render_prompt
from test_prompt_templates import CASES, FIXTURES, SNAPSHOTS, _expand


def main() -> None:
    print("Updating prompt snapshots from current templates. Review the resulting diff before committing.")
    for agent in prompt_template_names():
        fixture_set = json.loads((FIXTURES / f"{agent}.json").read_text(encoding="utf-8"))
        for case in CASES:
            path = SNAPSHOTS / agent / f"{case}.txt"
            path.parent.mkdir(parents=True, exist_ok=True)
            fixture = _expand(fixture_set[case])
            path.write_text(render_prompt(agent, **fixture).text, encoding="utf-8", newline="\n")
            print(path.relative_to(Path(__file__).parent))


if __name__ == "__main__":
    main()
