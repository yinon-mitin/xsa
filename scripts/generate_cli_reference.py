"""Generate a Markdown snapshot of safe CLI help output.

The script does not fetch subscriptions or run active checks. It invokes only
`--help` commands.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

COMMANDS = [
    ["xsa", "--help"],
    ["xsa", "quick", "--help"],
    ["xsa", "inspect", "--help"],
    ["xsa", "inspect-links", "--help"],
    ["xsa", "validate", "--help"],
    ["xsa", "raw", "export", "--help"],
    ["xsa", "config", "build", "--help"],
    ["xsa", "validator", "--help"],
    ["xsa", "cache", "--help"],
    ["xsa", "doctor", "--help"],
]


def main() -> None:
    output = Path("docs/command-reference.generated.md")
    sections: list[str] = [
        "# Generated CLI Help Reference",
        "",
        "Generated from `xsa --help` and command help output.",
        "",
    ]
    for command in COMMANDS:
        completed = subprocess.run(  # noqa: S603 - fixed local command list, no shell.
            command,
            check=True,
            capture_output=True,
            text=True,
        )
        sections.extend(
            [
                f"## `{' '.join(command)}`",
                "",
                "```text",
                completed.stdout.strip(),
                "```",
                "",
            ]
        )
    output.write_text("\n".join(sections), encoding="utf-8")
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
