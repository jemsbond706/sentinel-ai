"""Import the red-team and blue-team packs of a Hugging Face dataset into the Knowledge Center.

    python -m sentinel_api.knowledge_import <org-slug> <admin-username> [--from-dir DIR]

Each JSON file of the pack becomes one plain-text document: red-team files go to the
``penetration_testing`` category (shown on the Red page), blue-team files to ``cyber_defense``
(shown on the Blue page). The files go through the same path as an upload: sandboxed parsing,
chunking, the prompt-injection screen and duplicate detection by SHA-256, then embedding with the
organization's current model. Nothing is fine-tuned; the model only reads retrieved excerpts.

The dataset is gated: downloading needs ``HF_TOKEN`` (a read token of an account that accepted the
dataset's terms). ``--from-dir`` imports files downloaded beforehand, with no network or token.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from fastapi import HTTPException

from .inventory import Membership
from .knowledge import embed_document, store_document
from .storage import connect_postgres

DATASET = "Vyber07/cyber-security"
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 8


@dataclass(frozen=True)
class PackFile:
    path: str  # path inside the dataset repository
    category: str
    title: str


PACK: tuple[PackFile, ...] = tuple(
    PackFile(f"blue-team/{name}.json", "cyber_defense", f"Blue team: {title}")
    for name, title in (
        ("blue-team__attack-patterns-detection", "attack patterns and detection rules"),
        ("blue-team__blue-team-real-examples", "real examples"),
        ("blue-team__blue-team-realtime-scenarios", "real-time scenarios"),
        ("blue-team__defense-monitoring", "defense monitoring"),
        ("blue-team__hardening-guides", "hardening guides"),
        ("blue-team__incident-response-playbooks", "incident response playbooks"),
        ("blue-team__log-analysis-guide", "log analysis guide"),
        ("blue-team__threat-hunting-queries", "threat hunting queries"),
    )
) + tuple(
    PackFile(f"red-team/{name}.json", "penetration_testing", f"Red team: {title}")
    for name, title in (
        ("red-team-complete-playbook", "complete playbook"),
        ("red-team__attack-simulation", "attack simulation"),
        ("red-team__mitre-attack-tools", "MITRE ATT&CK tools"),
        ("red-team__red-team-real-examples", "real examples"),
        ("red-team__red-team-real-examples-2", "real examples 2"),
        ("red-team__red-team-realtime-scenarios", "real-time scenarios"),
        ("red-team__red-team-tools-instruction-dataset", "tool detection and defense"),
        ("web-app-penetration-testing", "web application testing"),
    )
)

TITLE_KEYS = (
    "name",
    "incident_type",
    "attack_pattern",
    "hunt_name",
    "system",
    "log_type",
    "scenario",
    "instruction",
    "Instruction",
    "id",
)


def label(key: str) -> str:
    return key.replace("_", " ").strip().capitalize()


def render(value, depth: int = 0) -> list[str]:
    """Readable text for one JSON value; keys become labels, lists become bullets."""
    pad = "  " * depth
    if depth > MAX_DEPTH:
        return []
    if isinstance(value, dict):
        if set(value) >= {"from", "value"}:  # one ShareGPT turn
            return [f"{pad}{label(str(value['from']))}: {value['value']}"]
        lines: list[str] = []
        for key, item in value.items():
            if item in (None, "", [], {}):
                continue
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}{label(str(key))}:")
                lines.extend(render(item, depth + 1))
            else:
                lines.append(f"{pad}{label(str(key))}: {item}")
        return lines
    if isinstance(value, list):
        lines = []
        for item in value:
            if isinstance(item, (dict, list)):
                lines.extend(render(item, depth))
            else:
                lines.append(f"{pad}- {item}")
        return lines
    return [f"{pad}{value}"]


def to_text(item: PackFile, raw: bytes) -> bytes:
    data = json.loads(raw)
    records = data if isinstance(data, list) else [data]
    out = [
        item.title,
        f"Source: huggingface.co/datasets/{DATASET} ({item.path}), Apache-2.0",
        "",
    ]
    for number, record in enumerate(records, 1):
        heading = next(
            (
                str(record[k])
                for k in TITLE_KEYS
                if isinstance(record, dict) and record.get(k)
            ),
            f"Entry {number}",
        )
        out += [f"== {heading[:160]}", *render(record), ""]
    return "\n".join(out).encode()


def download(item: PackFile, token: str) -> bytes:
    url = f"https://huggingface.co/datasets/{DATASET}/resolve/main/{item.path}"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 (fixed https URL)
        data = response.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("file larger than 2 MB")
    return data


def admin_member(slug: str, username: str) -> Membership:
    with connect_postgres() as connection:
        row = connection.execute(
            """SELECT a.id, m.org_id, m.role FROM local_accounts a
               JOIN memberships m ON m.account_id = a.id
               JOIN organizations o ON o.id = m.org_id
               WHERE o.slug = %s AND a.username = %s""",
            (slug, username),
        ).fetchone()
    if row is None:
        raise ValueError(f"{username} is not a member of {slug}")
    if row[2] != "admin":
        raise ValueError(f"{username} is not an administrator of {slug}")
    return Membership(actor_id=row[0], org_id=row[1], role="admin", username=username)


def run(member: Membership, source_dir: Path | None, token: str) -> int:
    failures = 0
    for item in PACK:
        name = Path(item.path).name
        try:
            raw = (
                (source_dir / name).read_bytes()
                if source_dir
                else download(item, token)
            )
            text = to_text(item, raw)
            created = store_document(
                member,
                Path(name).with_suffix(".txt").name,
                item.title,
                item.category,
                "text/plain",
                text,
            )
        except HTTPException as error:
            if error.status_code == 409:
                print(f"skip   {item.title}: already imported")
                continue
            failures += 1
            print(f"FAIL   {item.title}: {error.detail}", file=sys.stderr)
            continue
        except (OSError, ValueError, urllib.error.URLError) as error:
            failures += 1
            print(f"FAIL   {item.title}: {error}", file=sys.stderr)
            continue
        embed_document(member.org_id, member.actor_id, UUID(created["id"]))
        flagged = (
            f", {created['flagged_chunks']} flagged"
            if created["flagged_chunks"]
            else ""
        )
        print(f"added  {item.title}: {created['chunks']} chunks{flagged}")
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("slug", help="organization slug")
    parser.add_argument("username", help="administrator recorded as the uploader")
    parser.add_argument(
        "--from-dir", type=Path, help="import JSON files already downloaded here"
    )
    args = parser.parse_args()
    token = os.getenv("HF_TOKEN", "").strip()
    if args.from_dir is None and not token:
        parser.error("HF_TOKEN is not set (or pass --from-dir)")
    try:
        member = admin_member(args.slug, args.username)
    except ValueError as error:
        parser.error(str(error))
    sys.exit(1 if run(member, args.from_dir, token) else 0)


if __name__ == "__main__":
    main()
