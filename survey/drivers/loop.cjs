// Reads JSON commands on stdin, one per line, and answers each in order.
const readline = require('readline');
module.exports = function loop(handle) {
  const rl = readline.createInterface({ input: process.stdin });
  const queue = [];
  let busy = false;
  async function pump() {
    if (busy) return; busy = true;
    while (queue.length) {
      const msg = JSON.parse(queue.shift());
      let res;
      try { res = await handle(msg); } catch (e) { res = { ok: false, error: String(e && e.message || e).slice(0, 200) }; }
      process.stdout.write(JSON.stringify(res) + '\n');
    }
    busy = false;
  }
  rl.on('line', (l) => { queue.push(l); pump(); });
};
