"""Offline component inventory (CycloneDX-shaped JSON; see docs/COMPONENT_INVENTORY.md)."""

import argparse
import json
import re
from importlib import metadata
from pathlib import Path

PIN = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_,.-]+\])?=="
    r"([A-Za-z0-9][A-Za-z0-9_.+!-]*)"
)


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def license_label(value) -> str | None:
    """Keep short declarations, not license texts, paths, URLs or package metadata dumps."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    lower = value.lower()
    if lower in ("", "unknown", "none", "n/a") or lower.startswith("see license in "):
        return None
    pattern = r"[A-Za-z0-9][A-Za-z0-9 .()+_-]{0,119}"
    return value if re.fullmatch(pattern, value) else None


def component(name, version, ref, source, scope, license_value=None):
    label = license_label(license_value)
    status = "declared" if label else "unknown"
    return {
        "type": "library",
        "name": name,
        "version": version,
        "bom-ref": ref,
        **({"licenses": [{"license": {"name": label}}]} if label else {}),
        "properties": [
            {"name": "nazar:source", "value": source},
            {"name": "nazar:scope", "value": scope},
            {"name": "nazar:license-status", "value": status},
        ],
    }


def npm_inventory(lock: dict) -> list[dict]:
    if lock.get("lockfileVersion") != 3 or not isinstance(lock.get("packages"), dict):
        raise ValueError("Expected npm lockfile version 3 with packages")
    result = []
    for path, data in sorted(lock["packages"].items()):
        if not path:  # root application, not a dependency
            continue
        if (
            not path.startswith("node_modules/")
            or not data.get("version")
            or data.get("link")
        ):
            raise ValueError("Unsupported npm lock entry; review links manually")
        name = data.get("name") or path.rsplit("node_modules/", 1)[-1]
        scope = "development" if data.get("dev") else "runtime-or-optional"
        result.append(
            component(
                name,
                data["version"],
                f"npm:{path}",
                "npm-lock",
                scope,
                data.get("license"),
            )
        )
    return result


def pinned_requirements(body: str, allow_include: bool = False) -> dict[str, str]:
    pins: dict[str, str] = {}
    for raw in body.splitlines():
        line = raw.partition("#")[0].strip()
        if not line or (allow_include and line == "-r requirements.txt"):
            continue
        match = PIN.fullmatch(line)
        if not match:
            raise ValueError("Unsupported Python requirement; exact pins only")
        name, version = canonical(match[1]), match[2]
        if name in pins and pins[name] != version:
            raise ValueError("Conflicting Python pins")
        pins[name] = version
    return pins


def installed_metadata() -> dict[tuple[str, str], str | None]:
    """Only call in an isolated project environment; importing packages is unnecessary."""
    out: dict[tuple[str, str], str | None] = {}
    for dist in metadata.distributions():
        name, version = dist.metadata.get("Name"), dist.version
        if not name or not version:
            continue
        expr = license_label(dist.metadata.get("License-Expression"))
        label = expr or license_label(dist.metadata.get("License"))
        out[(canonical(name), version)] = label
    return out


def python_inventory(
    runtime: dict[str, str],
    dev: dict[str, str],
    installed: dict | None = None,
) -> list[dict]:
    if any(runtime.get(name, version) != version for name, version in dev.items()):
        raise ValueError("Conflicting Python runtime and development pins")
    found = installed or {}
    result = []
    pins = {**dev, **runtime}
    for name, version in sorted(pins.items()):
        key = (name, version)
        source = "python-pin-and-installed" if key in found else "python-pin"
        scope = "runtime" if name in runtime else "development"
        ref = f"pypi:{name}@{version}"
        result.append(component(name, version, ref, source, scope, found.get(key)))
    for (name, version), label in sorted(found.items()):
        if pins.get(name) != version:
            result.append(
                component(
                    name,
                    version,
                    f"pypi:{name}@{version}",
                    "python-installed",
                    "environment-only",
                    label,
                )
            )
    return result


def build(root: Path, installed: dict | None = None) -> dict:
    api = root / "apps/api"
    lock = (root / "apps/web/package-lock.json").read_text(encoding="utf-8")
    npm = npm_inventory(json.loads(lock))
    runtime = (api / "requirements.txt").read_text(encoding="utf-8")
    dev = (api / "requirements-dev.txt").read_text(encoding="utf-8")
    py = python_inventory(
        pinned_requirements(runtime),
        pinned_requirements(dev, allow_include=True),
        installed,
    )
    scope = "npm-lock-and-python-pins"
    if installed is not None:
        scope = "npm-lock-python-pins-and-selected-environment"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "NAZAR dependency inventory"},
            "properties": [
                {"name": "nazar:coverage", "value": scope},
                {"name": "nazar:license-verification", "value": "declarations-only"},
            ],
        },
        "components": npm + py,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="NAZAR checkout root")
    parser.add_argument(
        "--installed-python",
        action="store_true",
        help="Include metadata of this isolated Python environment",
    )
    args = parser.parse_args()
    installed = installed_metadata() if args.installed_python else None
    print(json.dumps(build(args.root, installed), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
