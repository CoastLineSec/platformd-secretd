#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt

root = Path(__file__).resolve().parents[2]
markdown = MarkdownIt()


def references(path):
    links, names = set(), set()
    for block in markdown.parse(path.read_text(encoding='utf-8')):
        for token in block.children or ():
            if token.type == 'code_inline':
                names.add(token.content.removesuffix('()'))
            if token.type not in ('link_open', 'image'):
                continue
            url = urlsplit(token.attrGet('href') or token.attrGet('src') or '')
            if url.scheme or url.netloc or not url.path:
                continue
            target = (path.parent / unquote(url.path)).resolve()
            if not target.is_relative_to(root) or not target.exists():
                raise SystemExit(f'{path}: invalid local reference: {url.path}')
            links.add(target)
    return links, names


links, _ = references(root / 'README.md')
guides = set((root / 'docs').glob('*.md'))
for path in sorted(guides | set((root / 'man').glob('*.xml'))):
    if path not in links:
        raise SystemExit(f'README.md: missing link to {path.relative_to(root)}')

links, names = set(), set()
for guide in guides:
    targets, identifiers = references(guide)
    links.update(targets)
    names.update(identifiers)

interface = root / 'src/secret/io.platformd.Secret.varlink'
idl = subprocess.check_output(['varlinkctl', 'validate-idl', interface], text=True)
if interface not in links or interface.stem not in names or f'interface {interface.stem}' not in idl.splitlines():
    raise SystemExit(f'docs: expected a reference to {interface.stem} and its interface definition')
for method in re.findall(r'^method (\w+)\(', idl, re.MULTILINE):
    if method not in names:
        raise SystemExit(f'docs: undocumented Varlink method: {interface.stem}.{method}')
