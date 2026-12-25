"""What changed between two ATT&CK bundles: python -m sentinel_api.attack_diff old.json new.json

Reads two files saved from https://github.com/mitre-attack/attack-stix-data and prints added, removed, renamed and
revoked techniques. Nothing is downloaded or stored.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def read(bundle: dict) -> dict[str, dict]:
    out: dict = {}
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("not a STIX bundle")
    for o in bundle.get("objects") or []:
        if o.get("type") != "attack-pattern":
            continue
        ref = next((r["external_id"] for r in o.get("external_references") or [] if r.get("source_name") == "mitre-attack" and "external_id" in r), None)  # fmt: skip
        if ref:
            out[ref] = {"name": o.get("name", ""), "live": not (o.get("revoked") or o.get("x_mitre_deprecated"))}  # fmt: skip
    return out


def compare(old: dict, new: dict) -> dict:
    a, b = read(old), read(new)
    live = lambda d: {k for k, v in d.items() if v["live"]}  # noqa: E731
    return {
        "added": sorted(live(b) - set(a)), "removed": sorted(live(a) - set(b)), "retired": sorted(k for k in live(a) if k in b and not b[k]["live"]),
        "renamed": sorted([k, a[k]["name"], b[k]["name"]] for k in live(a) & live(b) if a[k]["name"] != b[k]["name"]),
    }  # fmt: skip


if __name__ == "__main__":
    files = [json.loads(Path(p).read_text("utf-8")) for p in sys.argv[1:3]]
    print(json.dumps(compare(*files), ensure_ascii=False, indent=1))
