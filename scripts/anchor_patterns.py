"""Anchors the generated request builders' `pattern` checks with `\\z`, where they end with `$`.

PHP's `$` also matches before a final newline, so the spec's `^[0-9]{8}\\.[a-z0-9]{6}$` on `build`
passed `"20261105.0t53s5\\n"`, which was then sent as `%0A`. `\\z` is the end of the string.

    python3 scripts/anchor_patterns.py src/Internal/Api
"""

import pathlib
import re
import sys

PATTERN = re.compile(r'(preg_match\("/\^(?:[^"\\]|\\.)*?)\$/"')

anchored = 0
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.php")):
    text = path.read_text()
    text, n = PATTERN.subn(lambda m: m.group(1) + '\\\\z/"', text)
    if n:
        path.write_text(text)
        anchored += n
print(f"  {anchored} pattern checks anchored with \\z")
