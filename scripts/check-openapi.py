#!/usr/bin/env python3
"""Compare the paths, methods, parameters and codes of www/public/openapi.json
with the HTTP listener's source."""

import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = json.loads((root / "www/public/openapi.json").read_text())
daemon = root / "crates/exav/src"
exchange = (daemon / "daemon/http/exchange.rs").read_text()
framing = (daemon / "http_request.rs").read_text()

table = re.search(r"const ROUTES.*?= &\[(.*?)\n\];", exchange, re.S).group(1)
routes = {
    path: set(re.findall(r'"(\w+)"', methods))
    for path, methods in re.findall(r'\("([^"]+)", &\[([^\]]*)\]', table)
}
paths = spec["paths"]
failures = []


def same(what, code, file):
    if code != file:
        failures.append(f"{what}: code has {sorted(code)}, openapi.json {sorted(file)}")


same("paths", set(routes), set(paths))
for path, methods in routes.items():
    documented = {m.upper() for m in paths.get(path, {})} - {"OPTIONS"}
    same(f"methods of {path}", methods, documented)


def query(path):
    shared = spec["components"]["parameters"]
    found = (
        shared[p["$ref"].rsplit("/", 1)[1]] if "$ref" in p else p
        for p in paths[path]["post"]["parameters"]
    )
    return {p["name"] for p in found if p["in"] == "query"}


# `"key" if` with `!picture_only` where /api/v1.0/thumbnail does not take the key.
taken = re.findall(r'^ *"(\w+)" if (!picture_only && )?asked\.', exchange, re.M)
size = re.search(r'let size_key = if picture_only \{ "(\w+)" \} else \{ "(\w+)" \}', exchange)
same("query of /api/v1.0/scan", {k for k, _ in taken} | {size[2]}, query("/api/v1.0/scan"))
same("query of /api/v1.0/thumbnail", {k for k, no in taken if not no} | {size[1]}, query("/api/v1.0/thumbnail"))

answered = re.findall(r"(?:refusal\(|Response::json\(|=> )\s*([2-5]\d\d),", exchange)
for either in re.findall(r"let code = if .* \{ ([2-5]\d\d) \} else \{ ([2-5]\d\d) \};", exchange):
    answered += either
answered += re.findall(r"HTTP/1\.1 ([2-5]\d\d)", exchange)
answered += re.findall(r"\(([45]\d\d), \"", framing)
documented = {c for item in paths.values() for op in item.values() for c in op["responses"]}
# A path or method that is not there has no operation to hang its code on.
same("codes", set(answered) - {"404", "405"}, documented - {"default"})

for line in failures:
    print(line, file=sys.stderr)
sys.exit(1 if failures else 0)
