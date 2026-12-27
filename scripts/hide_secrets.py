"""Keeps the API key, and a login in the base URL, out of a dumped `Configuration`.

php-nextgen holds both in plain properties, which `var_dump`, `print_r`, `var_export`, an `(array)`
cast and `serialize` all print. PHP's `SensitiveParameterValue` shows none of them and cannot be
serialized, so the token is held in one, and so is a host that carries a login. The setters' own
arguments are marked too, or a stack trace would record them. It fails the generation when the
class changed shape.

    python3 scripts/hide_secrets.py src/Internal/Configuration.php
"""

import pathlib
import sys

EDITS = [
    (
        "    protected string $accessToken = '';\n",
        "    protected ?\\SensitiveParameterValue $accessToken = null;\n",
    ),
    (
        "    public function setAccessToken(string $accessToken): static\n    {\n"
        "        $this->accessToken = $accessToken;\n",
        "    public function setAccessToken(#[\\SensitiveParameter] string $accessToken): static\n    {\n"
        "        $this->accessToken = new \\SensitiveParameterValue($accessToken);\n",
    ),
    (
        "        return $this->accessToken;\n",
        "        return (string) $this->accessToken?->getValue();\n",
    ),
    (
        "    protected string $host = ",
        "    protected \\SensitiveParameterValue|string $host = ",
    ),
    (
        "    public function setHost(string $host): static\n    {\n        $this->host = $host;\n",
        "    public function setHost(#[\\SensitiveParameter] string $host): static\n    {\n"
        "        $this->host = str_contains($host, '@') ? new \\SensitiveParameterValue($host) : $host;\n",
    ),
    (
        "        return $this->host;\n",
        "        return $this->host instanceof \\SensitiveParameterValue ? $this->host->getValue() : $this->host;\n",
    ),
]

path = pathlib.Path(sys.argv[1])
text = path.read_text()
for old, new in EDITS:
    if text.count(old) != 1:
        sys.exit(f"{path}: {old.strip()!r} found {text.count(old)} times, want 1: the class changed shape")
    text = text.replace(old, new)
path.write_text(text)
print("  the token and a host with a login are held where no dump shows them")
