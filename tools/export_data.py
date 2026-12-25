#!/usr/bin/env python3
"""Export Promptproof's check table to web/checks.json so the JS engine shares the exact same rules."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import promptproof as pp  # noqa: E402

data = {"VERSION": pp.VERSION, "SEVERITIES": pp.SEVERITIES, "LEVELS": pp.LEVELS, "CHECKS": pp.CHECKS}
out = os.path.join(HERE, "..", "web", "checks.json")
with open(out, "w", encoding="utf-8") as fh:
    json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
print("wrote", os.path.relpath(out), "-", len(pp.CHECKS), "checks")
