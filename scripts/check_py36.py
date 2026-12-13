#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# ------------------------------------------------------------------------------
# OraDBA - Oracle Database Infrastructure and Security, 5630 Muri, Switzerland
# ------------------------------------------------------------------------------
# Name.......: check_py36.py
# Author.....: Stefan Oehrli (oes) stefan.oehrli@oradba.ch
# Date.......: 2026.12.11
# Version....: 1.0.0
# Purpose....: Syntax and import gate for tools/*.py on the oldest supported
#              interpreter (Python 3.6, Oracle Linux 7 system python). Must run
#              UNDER Python 3.6 - `make lint-py36` starts it in the
#              python:3.6-slim container, CI does the same.
# Usage.....: python3.6 scripts/check_py36.py [tools_dir]
# Notes......: Step 1 compiles every file (catches syntax such as a misplaced
#              `from __future__ import annotations`). Step 2 imports every
#              module (catches stdlib modules newer than 3.6, e.g. dataclasses).
#              Modules with a documented optional third-party dependency are
#              compiled but not imported - the gate names each of them.
# License...: Apache License Version 2.0
# ------------------------------------------------------------------------------
"""Fail when any tools/*.py does not compile or import on Python 3.6."""

import glob
import os
import sys

# Module -> optional third-party dependency it imports at top level.
OPTIONAL_DEPS = {
    "md_to_html": "markdown",
}


def main() -> int:
    tools_dir = sys.argv[1] if len(sys.argv) > 1 else "tools"
    found = "{}.{}".format(*sys.version_info[:2])
    if found != "3.6":
        print(f"ERROR: must run under Python 3.6, found {found}", file=sys.stderr)
        return 2
    files = sorted(glob.glob(os.path.join(tools_dir, "*.py")))
    if not files:
        print(f"ERROR: no *.py files in {tools_dir} - nothing checked", file=sys.stderr)
        return 2
    sys.path.insert(0, tools_dir)
    failed = 0
    for path in files:
        module = os.path.splitext(os.path.basename(path))[0]
        try:
            with open(path, encoding="utf-8") as handle:
                compile(handle.read(), path, "exec")
            if module in OPTIONAL_DEPS:
                dep = OPTIONAL_DEPS[module]
                print(f"SKIP-IMPORT {path} (optional dependency {dep!r}) - compiled only")
                continue
            __import__(module)
            print(f"ok {path}")
        except Exception as exc:  # noqa: BLE001 - report every failure kind
            failed += 1
            print(f"FAIL {path}: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(f"checked {len(files)} file(s), {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
