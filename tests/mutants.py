"""Copies of the package with one check deleted, to show that the check is needed."""
import importlib
import re
import sys
import tempfile
from pathlib import Path

import mtc

SOURCE = Path(mtc.__file__).parent
MARK = re.compile(r"^(\s*)(\S.*?)  # check: ([a-z0-9-]+)$", re.M)


def checks():
    """{name of the check: the file it is in}, read from the source itself."""
    found = {}
    for path in sorted(SOURCE.glob("*.py")):
        for m in MARK.finditer(path.read_text(encoding="utf-8")):
            assert m[3] not in found, f"{m[3]} is marked twice"
            found[m[3]] = path.name
    return found


def edited(name, change):
    """Import a copy of the package under another name. change(file name, text) returns the text to use."""
    folder = Path(tempfile.mkdtemp(prefix="mutant-"))
    package = folder / name
    package.mkdir()
    for path in SOURCE.glob("*.py"):
        (package / path.name).write_text(change(path.name, path.read_text(encoding="utf-8")), encoding="utf-8")
    sys.path.insert(0, str(folder))
    try:
        copy = importlib.import_module(name)
        for part in ("authority", "client", "cosigner", "monitor"):
            importlib.import_module(f"{name}.{part}")
    finally:
        sys.path.remove(str(folder))
    return copy


def without(check):
    """The package as it would be if somebody had forgotten this one check."""
    hits = []

    def change(_, text):
        def drop(m):
            if m[3] != check:
                return m[0]
            hits.append(m[0])
            return f"{m[1]}pass  # {check} was deleted"
        return MARK.sub(drop, text)

    copy = edited("mtc_without_" + check.replace("-", "_"), change)
    assert len(hits) == 1, f"{check}: {len(hits)} lines changed"
    return copy
