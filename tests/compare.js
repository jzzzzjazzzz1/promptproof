const fs = require('fs'), path = require('path');
const PP = require('../web/engine.js');
const dir = process.argv[2], out = {};
for (const fn of fs.readdirSync(dir).sort()) {
  if (!/\.(txt|md)$/.test(fn)) continue;
  out[fn] = PP.analyze(fs.readFileSync(path.join(dir, fn), 'utf8'), fn);
}
process.stdout.write(JSON.stringify(out));
