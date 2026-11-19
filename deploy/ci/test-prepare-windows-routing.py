#!/usr/bin/env python3
"""Проверяет комплектацию и целостность загрузчика привилегированной установки."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "routing_package", Path(__file__).with_name("prepare-windows-routing.py"))
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class WindowsRoutingPackage(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="aivpn-windows-package-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.driver = self.root / "input.sys"
        self.driver.write_bytes(b"fixture driver")
        for name in PACKAGE.NAMES[:-1]:
            (self.root / name).write_bytes(name.encode())

    def test_classic_package_has_no_privileged_activation(self):
        PACKAGE.prepare(self.root)
        bootstrap = (self.root / "routing-bootstrap.nsh").read_text()
        self.assertTrue(bootstrap.startswith("!define ROUTING_ENABLED 0\n"))
        self.assertIn("ROUTING_BOOTSTRAP", bootstrap)
        self.assertFalse((self.root / "aivpn-app-routing.sys").exists())

    def test_full_package_binds_exact_files_and_script_snapshot(self):
        PACKAGE.prepare(self.root, self.driver, "385249.158")
        manifest = json.loads((self.root / "routing-manifest.json").read_text())
        self.assertEqual(set(manifest["files"]), set(PACKAGE.NAMES))
        for name, digest in manifest["files"].items():
            self.assertEqual(digest, hashlib.sha256((self.root / name).read_bytes()).hexdigest())
        setup = (self.root / "routing-setup.ps1").read_bytes()
        bootstrap = (self.root / "routing-bootstrap.nsh").read_text().replace("$$", "$")
        self.assertIn(base64.b64encode(hashlib.sha256(setup).digest()).decode(), bootstrap)
        self.assertIn(json.dumps(manifest, separators=(",", ":")), setup.decode())
        # Команда вместе с путем PowerShell помещается в обычную сборку NSIS.
        self.assertLess(len(bootstrap) + 180, 1024)
        self.assertNotIn("-File", bootstrap)
        self.assertRegex(bootstrap, re.escape("[ScriptBlock]::Create"))

    def test_partial_driver_configuration_is_refused(self):
        for driver, altitude in [(self.driver, None), (None, "385249.158")]:
            with self.subTest(driver=driver, altitude=altitude), self.assertRaises(ValueError):
                PACKAGE.prepare(self.root, driver, altitude)

    def test_unknown_altitude_and_link_are_refused(self):
        with self.assertRaises(ValueError):
            PACKAGE.prepare(self.root, self.driver, "385249;bad")
        alias = self.root / "alias.sys"
        alias.symlink_to(self.driver)
        with self.assertRaises(ValueError):
            PACKAGE.prepare(self.root, alias, "385249.158")

    def test_missing_worker_cannot_produce_activating_package(self):
        (self.root / "aivpn-packet-worker.exe").unlink()
        with self.assertRaises(ValueError):
            PACKAGE.prepare(self.root, self.driver, "385249.158")
        self.assertFalse((self.root / "routing-bootstrap.nsh").exists())


if __name__ == "__main__":
    unittest.main()
