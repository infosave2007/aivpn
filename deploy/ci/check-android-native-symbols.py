#!/usr/bin/env python3
"""Checks that Android release packages ship a stripped native library and
that the app bundle carries its symbol table for Google Play crash reports."""

import argparse
import struct
import sys
import zipfile

LIBRARY = 'libaivpn_core.so'
ABIS = ('arm64-v8a', 'armeabi-v7a')
SYMBOLS_DIR = 'BUNDLE-METADATA/com.android.tools.build.debugsymbols'


def section_names(data):
    """Returns the section names of an ELF file (32- or 64-bit, little-endian)."""
    if data[:4] != b'\x7fELF' or data[5] != 1:
        raise ValueError('not a little-endian ELF file')
    if data[4] == 2:
        shoff, = struct.unpack_from('<Q', data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3A)
        header = '<IIQQQQIIQQ'
    elif data[4] == 1:
        shoff, = struct.unpack_from('<I', data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x2E)
        header = '<IIIIIIIIII'
    else:
        raise ValueError('unknown ELF class')
    sections = [struct.unpack_from(header, data, shoff + index * shentsize) for index in range(shnum)]
    strings = sections[shstrndx]
    table = data[strings[4]:strings[4] + strings[5]]
    return {table[name:table.index(b'\0', name)].decode() for name, *_ in sections}


def check(archive, prefix, errors, bundle):
    with zipfile.ZipFile(archive) as package:
        entries = set(package.namelist())
        for abi in ABIS:
            library = f'{prefix}lib/{abi}/{LIBRARY}'
            if library not in entries:
                errors.append(f'{archive}: {library} is missing')
                continue
            if '.symtab' in section_names(package.read(library)):
                errors.append(f'{archive}: {library} is not stripped')
            if not bundle:
                continue
            symbols = f'{SYMBOLS_DIR}/{abi}/{LIBRARY}.sym'
            if symbols not in entries:
                errors.append(f'{archive}: {symbols} is missing')
            elif '.symtab' not in section_names(package.read(symbols)):
                errors.append(f'{archive}: {symbols} has no symbol table')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--aab', action='append', default=[])
    parser.add_argument('--apk', action='append', default=[])
    args = parser.parse_args()
    if not args.aab and not args.apk:
        parser.error('pass at least one --aab or --apk')
    errors = []
    for archive in args.aab:
        check(archive, 'base/', errors, bundle=True)
    for archive in args.apk:
        check(archive, '', errors, bundle=False)
    for error in errors:
        print('FAIL: ' + error, file=sys.stderr)
    if errors:
        return 1
    print('PASS: native libraries are stripped and the bundle carries their symbols')
    return 0


if __name__ == '__main__':
    sys.exit(main())
