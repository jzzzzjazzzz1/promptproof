import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import promptproof as pp
d = sys.argv[1]
out = {}
for fn in sorted(os.listdir(d)):
    if not fn.endswith((".txt", ".md")): continue
    out[fn] = pp.analyze(open(os.path.join(d, fn), encoding="utf-8").read(), fn)
json.dump(out, sys.stdout, ensure_ascii=False)
