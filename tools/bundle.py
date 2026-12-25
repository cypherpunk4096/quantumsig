#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Make dist/qsig.js: the module in one file, for a page that loads it with <script type="module">.
Run from anywhere. --check writes nothing and exits 1 if dist/qsig.js is not what the sources make."""
import re, pathlib, sys
R = pathlib.Path(__file__).resolve().parent.parent
strip = lambda f: re.sub(r"(?m)^import .*\n", "", (R / f).read_text())
out = ("// SPDX-License-Identifier: GPL-3.0-or-later\n/* qsig.js: quantumsig in one file, for a page (it is a module: load it with type=\"module\"). Made by tools/bundle.py from sha256.js, schemes/ and quantumsig.js;\n"
       " * do not edit it here. https://github.com/cypherpunk4096/quantumsig */\n")
out += strip("sha256.js").replace("export function sha256", "function sha256")
out += strip("schemes/ed25519.js").replace("export const ed25519", "const ed25519")
out += strip("schemes/hash1.js").replace("export const hash1", "const hash1")
out += strip("quantumsig.js")
if "--check" in sys.argv:
    cur = (R / "dist/qsig.js"); ok = cur.exists() and cur.read_text() == out
    print("dist/qsig.js is", "current" if ok else "STALE: run tools/bundle.py"); sys.exit(0 if ok else 1)
(R / "dist").mkdir(exist_ok=True)
(R / "dist/qsig.js").write_text(out)
print("dist/qsig.js", len(out.encode()), "bytes")
