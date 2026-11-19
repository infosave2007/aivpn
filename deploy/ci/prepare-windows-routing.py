#!/usr/bin/env python3
"""Готовит проверяемую часть Windows-комплекта без загрузок и подписи драйвера."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import shutil

REPO = Path(__file__).resolve().parents[2]
NAMES = ("aivpn-routing-service.exe", "aivpn-packet-worker.exe",
         "aivpn-app-control.exe", "aivpn-app-routing.sys")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare(package, driver=None, altitude=None):
    package = Path(package)
    if bool(driver) != bool(altitude):
        raise ValueError("Для драйвера нужны файл и явно заданная высота minifilter")
    if driver and not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,16})?", altitude):
        raise ValueError("Некорректная высота minifilter")
    files = {}
    if driver:
        driver = Path(driver)
        if driver.is_symlink() or not driver.is_file():
            raise ValueError("Нужен обычный файл подписанного драйвера")
        shutil.copyfile(driver, package / NAMES[-1])
        for name in NAMES:
            path = package / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("В комплекте нет обычного файла " + name)
            files[name] = digest(path.read_bytes())
    manifest = json.dumps({"version": 1, "altitude": altitude, "files": files},
                          separators=(",", ":")).encode()
    setup = (REPO / "deploy/install-app-routing.ps1").read_text(encoding="utf-8-sig").replace(
        "[string]$BundleManifest,",
        "[string]$BundleManifest = '" + manifest.decode() + "',",
        1).encode("utf-8-sig")
    (package / "routing-setup.ps1").write_bytes(setup)
    (package / "routing-manifest.json").write_bytes(manifest)
    # NSIS передает временный каталог через окружение. Исполняется проверенный
    # снимок текста в памяти, поэтому подмена файла после проверки не влияет.
    command = (
        "$ErrorActionPreference='Stop';try{"
        "$d=$env:AIVPN_SETUP_SOURCE;"
        "$b=[IO.File]::ReadAllBytes((Join-Path $d 'routing-setup.ps1'));"
        "$h=[Security.Cryptography.SHA256]::Create().ComputeHash($b);"
        "if([Convert]::ToBase64String($h)-ne'"
        + base64.b64encode(hashlib.sha256(setup).digest()).decode()
        + "'){throw 'Не совпадает контрольная сумма установочного сценария'};"
        "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($b).TrimStart([char]0xfeff))) "
        "-Action $env:AIVPN_SETUP_ACTION -SourceDirectory $d;exit 0"
        "}catch{[Diagnostics.EventLog]::WriteEntry('AivpnAppRouting',"
        "($_.Exception.Message+' '+$_.ScriptStackTrace));exit 1}"
    )
    (package / "routing-bootstrap.nsh").write_text(
        f'!define ROUTING_ENABLED {int(bool(driver))}\n!define ROUTING_BOOTSTRAP "'
        + command.replace("$", "$$") + '"\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--driver", type=Path)
    parser.add_argument("--altitude")
    args = parser.parse_args()
    prepare(args.package, args.driver, args.altitude)


if __name__ == "__main__":
    main()
