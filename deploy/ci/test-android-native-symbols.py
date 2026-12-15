#!/usr/bin/env python3
"""Tests for check-android-native-symbols.py on synthetic ELF libraries."""

import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

CHECK = Path(__file__).resolve().with_name('check-android-native-symbols.py')
SYMBOLS = 'BUNDLE-METADATA/com.android.tools.build.debugsymbols'


def elf(sections, wide):
    """Builds an ELF file that holds only the named sections and their names."""
    names = list(sections) + ['.shstrtab']
    table = b'\0'
    offsets = []
    for name in names:
        offsets.append(len(table))
        table += name.encode() + b'\0'
    header_size, entry_size = (64, 64) if wide else (52, 40)
    table_offset = header_size
    section_offset = table_offset + len(table)
    ident = b'\x7fELF' + bytes([2 if wide else 1, 1, 1]) + bytes(9)
    count = len(names) + 1
    if wide:
        header = ident + struct.pack('<HHIQQQIHHHHHH', 3, 183, 1, 0, 0, section_offset, 0,
                                     header_size, 0, 0, entry_size, count, count - 1)
        entry = '<IIQQQQIIQQ'
    else:
        header = ident + struct.pack('<HHIIIIIHHHHHH', 3, 40, 1, 0, 0, section_offset, 0,
                                     header_size, 0, 0, entry_size, count, count - 1)
        entry = '<IIIIIIIIII'
    headers = struct.pack(entry, *([0] * 10))
    for index, name in enumerate(names):
        last = name == '.shstrtab'
        headers += struct.pack(entry, offsets[index], 3 if last else 1, 0, 0,
                               table_offset if last else 0, len(table) if last else 0, 0, 0, 1, 0)
    return header + table + headers


STRIPPED = ['.text', '.dynsym']
UNSTRIPPED = ['.text', '.dynsym', '.symtab', '.strtab']


class NativeSymbolsTest(unittest.TestCase):
    def package(self, directory, name, entries):
        path = Path(directory) / name
        with zipfile.ZipFile(path, 'w') as package:
            for entry, data in entries.items():
                package.writestr(entry, data)
        return str(path)

    def bundle(self, directory, library=STRIPPED, symbols=UNSTRIPPED, drop=None):
        entries = {}
        for abi, wide in (('arm64-v8a', True), ('armeabi-v7a', False)):
            entries[f'base/lib/{abi}/libaivpn_core.so'] = elf(library, wide)
            entries[f'{SYMBOLS}/{abi}/libaivpn_core.so.sym'] = elf(symbols, wide)
        entries.pop(drop, None)
        return self.package(directory, 'app.aab', entries)

    def apk(self, directory, library=STRIPPED):
        return self.package(directory, 'app.apk', {
            'lib/arm64-v8a/libaivpn_core.so': elf(library, True),
            'lib/armeabi-v7a/libaivpn_core.so': elf(library, False),
        })

    def run_check(self, *args):
        return subprocess.run([sys.executable, str(CHECK), *args], capture_output=True, text=True)

    def test_release_packages_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_check('--aab', self.bundle(directory), '--apk', self.apk(directory))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unstripped_bundle_library_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_check('--aab', self.bundle(directory, library=UNSTRIPPED))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('base/lib/arm64-v8a/libaivpn_core.so is not stripped', result.stderr)
        self.assertIn('base/lib/armeabi-v7a/libaivpn_core.so is not stripped', result.stderr)

    def test_missing_symbols_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_check('--aab', self.bundle(
                directory, drop=f'{SYMBOLS}/armeabi-v7a/libaivpn_core.so.sym'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('armeabi-v7a/libaivpn_core.so.sym is missing', result.stderr)

    def test_symbols_without_table_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_check('--aab', self.bundle(directory, symbols=STRIPPED))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('has no symbol table', result.stderr)

    def test_unstripped_apk_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_check('--apk', self.apk(directory, library=UNSTRIPPED))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('lib/arm64-v8a/libaivpn_core.so is not stripped', result.stderr)


if __name__ == '__main__':
    unittest.main()
