"""Installation-only declarative provider inventory.

This adapter contains no runtime appearance logic. Read one authenticated
root-owned JSON source and admit its exact provider identities before
constructing any archive member name or target directory.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
import stat

MAX_CATALOG = 256 * 1024
ID = re.compile(r'[a-z][a-z0-9-]{0,79}\Z')
ASSET = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\Z')
COLOR = re.compile(r'#[0-9a-f]{6}\Z')
STYLES = ('Adwaita', 'Adwaita-Dark', 'Breeze', 'kvantum')


@dataclass(frozen=True)
class Theme:
    identity: str
    family: str
    label: str
    dark: bool
    qt_source: str | None
    style: str
    gtk: str
    kvantum: str | None
    background: str
    foreground: str
    accent: str


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate appearance catalog key')
        result[key] = value
    return result


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def label(value):
    return isinstance(value, str) and 1 <= len(value.encode('utf-8')) <= 256 and value.isprintable()


def decode_variants(raw: bytes) -> tuple[Theme, ...]:
    if not 0 < len(raw) <= MAX_CATALOG:
        raise ValueError('appearance catalog exceeds installation budget')
    document = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    if (not isinstance(document, dict) or set(document) != {
            'schema', 'profiles', 'components', 'families', 'icons', 'pointers'}
            or type(document['schema']) is not int or document['schema'] != 1
            or not isinstance(document['families'], list)
            or not 1 <= len(document['families']) <= 256):
        raise ValueError('invalid appearance catalog')
    families, identities, result = set(), set(), []
    for family in document['families']:
        if (not isinstance(family, dict) or set(family) != {'id', 'label', 'variants'}
                or not matches(ID, family['id']) or family['id'] in families
                or not label(family['label']) or not isinstance(family['variants'], list)
                or not 1 <= len(family['variants']) <= 64):
            raise ValueError('invalid appearance provider family')
        identity = family['id']
        families.add(identity)
        for row in family['variants']:
            if (not isinstance(row, dict) or set(row) != {
                    'id', 'label', 'dark', 'qt_source', 'style', 'gtk', 'kvantum',
                    'background', 'foreground', 'accent'}
                    or not matches(ID, row['id']) or not row['id'].startswith(identity + '-')
                    or row['id'] in identities or not label(row['label'])
                    or type(row['dark']) is not bool or row['style'] not in STYLES
                    or any(not matches(COLOR, row[key]) for key in ('background', 'foreground', 'accent'))):
                raise ValueError('invalid appearance provider identity')
            qt_source = row['qt_source']
            expected_gtk = (('Adwaita-dark' if row['dark'] else 'Adwaita')
                            if identity == 'adwaita' else 'Labwc-' + row['id'])
            expected_qt = 'Labwc-' + row['id'] if qt_source is not None else None
            if (row['gtk'] != expected_gtk or row['kvantum'] != expected_qt
                    or (qt_source is not None and not matches(ASSET, qt_source))
                    or (qt_source is not None) != (row['style'] == 'kvantum')):
                raise ValueError('appearance GTK/Qt provider pairing differs')
            identities.add(row['id'])
            result.append(Theme(row['id'], identity, row['label'], row['dark'],
                                qt_source, row['style'], row['gtk'], row['kvantum'],
                                row['background'], row['foreground'], row['accent']))
            if len(result) > 256:
                raise ValueError('appearance provider inventory exceeds budget')
    return tuple(result)


def installed_variants(tree) -> tuple[Theme, ...]:
    with tree.open_read('catalog.json', limit=MAX_CATALOG) as (stream, info):
        if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o644:
            raise ValueError('unsafe installed appearance catalog metadata')
        raw = stream.read(MAX_CATALOG + 1)
        if len(raw) != info.st_size:
            raise ValueError('appearance catalog changed size')
    return decode_variants(raw)
