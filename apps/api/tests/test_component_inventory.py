"""Offline synthetic manifests; no package installation or external calls."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from sentinel_api import component_inventory as inventory


class ComponentInventory(unittest.TestCase):
    def test_npm_nested_versions_and_licenses(self):
        lock = {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "fixture", "version": "0.1"},
                "node_modules/@sample/lib": {"version": "1.0", "license": "MIT"},
                "node_modules/one/node_modules/@sample/lib": {
                    "version": "2.0",
                    "dev": True,
                },
            },
        }
        items = inventory.npm_inventory(lock)
        self.assertEqual(len(items), 2)
        self.assertEqual({x["name"] for x in items}, {"@sample/lib"})
        self.assertEqual(len({x["bom-ref"] for x in items}), 2)
        self.assertEqual(items[0]["licenses"], [{"license": {"name": "MIT"}}])
        self.assertNotIn("licenses", items[1])
        self.assertEqual(items[1]["properties"][1]["value"], "development")

    def test_python_pins_and_version_matched_licenses(self):
        runtime = inventory.pinned_requirements("# comment\nDemo_Lib[test]==1.0\n")
        dev = inventory.pinned_requirements(
            "-r requirements.txt\nTool==2.0 # test\n",
            allow_include=True,
        )
        fixtures = {
            ("demo-lib", "1.0"): "MIT",
            ("tool", "9.0"): "BSD-3-Clause",
            ("transitive", "3.0"): None,
        }
        items = inventory.python_inventory(runtime, dev, fixtures)
        by_ref = {x["bom-ref"]: x for x in items}
        self.assertEqual(len(items), 4)
        declared = by_ref["pypi:demo-lib@1.0"]["licenses"][0]["license"]
        self.assertEqual(declared["name"], "MIT")
        self.assertNotIn("licenses", by_ref["pypi:tool@2.0"])
        self.assertEqual(
            by_ref["pypi:tool@9.0"]["properties"][1]["value"],
            "environment-only",
        )
        self.assertNotIn("licenses", by_ref["pypi:transitive@3.0"])

    def test_unsupported_manifests_fail_rather_than_omit(self):
        for body in ("pkg>=1", "-r other.txt", "pkg==1\npkg==2"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                inventory.pinned_requirements(body, allow_include=True)
        with self.assertRaises(ValueError):
            inventory.npm_inventory({"lockfileVersion": 2, "packages": {}})
        with self.assertRaises(ValueError):
            inventory.npm_inventory(
                {
                    "lockfileVersion": 3,
                    "packages": {"node_modules/local": {"link": True}},
                }
            )
        with self.assertRaises(ValueError):
            inventory.python_inventory({"pkg": "1"}, {"pkg": "2"})

    def test_license_labels_are_not_license_text_or_links(self):
        for value in (
            None,
            "UNKNOWN",
            "a\nb",
            "https://example.invalid/license",
            "SEE LICENSE IN COPYING",
            "x" * 121,
        ):
            with self.subTest(value=value):
                self.assertIsNone(inventory.license_label(value))
        label = "MIT OR Apache-2.0"
        self.assertEqual(inventory.license_label(label), label)
        self.assertEqual(inventory.license_label("UNLICENSED"), "UNLICENSED")

    def test_installed_metadata_does_not_import_distributions(self):
        fixtures = [
            SimpleNamespace(
                metadata={"Name": "Sample_Lib", "License-Expression": "MIT"},
                version="1.0",
            ),
            SimpleNamespace(
                metadata={"Name": "Other", "License": "long\ntext"},
                version="2.0",
            ),
            SimpleNamespace(metadata={}, version="0.1"),
        ]
        with mock.patch.object(
            inventory.metadata,
            "distributions",
            return_value=fixtures,
        ):
            self.assertEqual(
                inventory.installed_metadata(),
                {("sample-lib", "1.0"): "MIT", ("other", "2.0"): None},
            )

    def test_build_is_deterministic_and_does_not_export_registry_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "apps/api").mkdir(parents=True)
            (root / "apps/web").mkdir()
            (root / "apps/api/requirements.txt").write_text(
                "Example==1.0\n",
                encoding="utf-8",
            )
            (root / "apps/api/requirements-dev.txt").write_text(
                "-r requirements.txt\n",
                encoding="utf-8",
            )
            lock = {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/sample": {
                        "version": "1.0",
                        "resolved": "https://example.invalid/fixture",
                    }
                },
            }
            (root / "apps/web/package-lock.json").write_text(
                json.dumps(lock),
                encoding="utf-8",
            )
            first = inventory.build(root)
            self.assertEqual(first, inventory.build(root))
            self.assertEqual(first["bomFormat"], "CycloneDX")
            self.assertEqual(len(first["components"]), 2)
            self.assertNotIn("example.invalid", json.dumps(first))
            self.assertNotIn(tmp, json.dumps(first))


if __name__ == "__main__":
    unittest.main()
