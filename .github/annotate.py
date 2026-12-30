"""Turn a failed test log into GitHub error annotations, so the failing tests are named on the run's page.

python .github/annotate.py /tmp/live.txt
"""

import re
import sys

LIMIT, EACH = 9, 3500


def blocks(text: str) -> list[str]:
    found = [
        part.strip()
        for part in re.split(r"\n={20,}\n", text)
        if re.match(r"(FAIL|ERROR): ", part.strip())
    ]
    if not found:  # node --test: a failed test and what follows it
        lines = text.splitlines()
        found = [
            "\n".join(lines[i : i + 25])
            for i, line in enumerate(lines)
            if re.match(r"\s*(✖|not ok) ", line)
        ]
    return found


def main(path: str) -> None:
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        print(f"::error::no log at {path}")
        return
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    for block in [
        *blocks(text)[:LIMIT],
        "last lines:\n" + "\n".join(text.splitlines()[-30:]),
    ]:
        body = block[:EACH].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
        print(f"::error::{body}")


if __name__ == "__main__":
    main(sys.argv[1])
