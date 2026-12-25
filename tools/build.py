#!/usr/bin/env python3
"""Inline checks.json + engine.js + samples into web/app.html -> dist/promptproof.html."""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
W = os.path.join(ROOT, "web")
subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "export_data.py")])


def read(*parts):
    return open(os.path.join(*parts), encoding="utf-8", newline="").read()


def js_json(obj, ascii_only=False):
    return json.dumps(obj, ensure_ascii=ascii_only, separators=(",", ":")).replace("<", "\\u003c")


SAMPLES = [("Weak", "weak.txt"), ("DevOps agent", "agent.txt"), ("Minimal", "minimal.txt"), ("Hardened", "hardened.txt")]
samples = [{"name": n, "text": read(W, "samples", f)} for n, f in SAMPLES]

app = read(W, "app.html")
parts = {
    "/*DATA*/": js_json(json.load(open(os.path.join(W, "checks.json"), encoding="utf-8"))),
    "/*ENGINE*/": read(W, "engine.js"),
    "/*SAMPLES*/": js_json(samples, ascii_only=True),
}
out = app
for k, v in parts.items():
    assert out.count(k) == 1, k
    out = out.replace(k, v)
for body in re.findall(r"<script>(.*?)</script>", out, re.S):
    for bad in ("<!--", "<script", "</script"):
        assert bad not in body.lower(), "unsafe sequence %r in inline script" % bad
os.makedirs(os.path.join(ROOT, "dist"), exist_ok=True)
dst = os.path.join(ROOT, "dist", "promptproof.html")
open(dst, "w", encoding="utf-8").write(out)
# a copy for GitHub Pages
os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
open(os.path.join(ROOT, "docs", "index.html"), "w", encoding="utf-8").write(out)
print("wrote", os.path.relpath(dst, ROOT), "and docs/index.html", "%.1f KB" % (len(out.encode()) / 1024))
