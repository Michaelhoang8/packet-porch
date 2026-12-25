import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { parseCapture } from '../container.js';
import { analyzeTCP } from '../tcp.js';
import { diagnose, simplify } from '../slow/diagnose.js';

const read = (path) => {
  const raw = readFileSync(new URL(path, import.meta.url)),
    capture = parseCapture(raw),
    byId = new Map(capture.packets.map((p) => [p.id, p]));
  return analyzeTCP(capture, raw).connections.map((c) =>
    diagnose(simplify(c.packetIds.map((id) => byId.get(id)), raw)),
  );
};
const near = (value, want, slack) => assert.ok(Math.abs(value - want) <= slack, `${value} is not near ${want}`);

test('each sample blames the problem that was built into it', () => {
  for (const [name, who] of Object.entries({ answer: 'sender', far: 'road', lost: 'lost', reader: 'reader' }))
    assert.equal(read(`../slow/samples/${name}.pcapng`)[0].worst, who, name);
});

test('it measures the 900 ms the server really waited, and the real trip times', () => {
  const [answer] = read('../slow/samples/answer.pcapng'),
    [far] = read('../slow/samples/far.pcapng');
  near(answer.totals.sender, 900, 5);
  near(answer.lag[1], 30, 1.5);
  near(far.lag[1], 190, 1.5);
});

test('every moment is blamed exactly once', () => {
  for (const name of ['answer', 'far', 'lost', 'reader', 'mixed']) {
    const [r] = read(`../slow/samples/${name}.pcapng`);
    near(Object.values(r.totals).reduce((a, b) => a + b, 0), r.total, 0.01);
    assert.equal(r.parts[0].from, 0);
    r.parts.slice(1).forEach((p, i) => near(p.from, r.parts[i].to, 1e-6));
  }
});

test('the older capture with a slow reader is blamed on the reader', () => {
  assert.equal(read('../captures/local-tcp.pcapng')[1].worst, 'reader');
});

test('files with no usable data do not break it', () => {
  assert.equal(diagnose([]).worst, null);
  assert.doesNotThrow(() => read('../docs/sample.pcap'));
});

test('the published scores match the recorded trials', () => {
  for (const [name, clear, right] of [['trials', 92, 89], ['bumpy', 68, 52]]) {
    const rows = JSON.parse(readFileSync(new URL(`../slow/lab/${name}.json`, import.meta.url))),
      told = rows.flatMap((r) => {
        const [a, b] = Object.keys(r.saved).sort((x, y) => r.saved[y] - r.saved[x]);
        return r.saved[a] < 1.25 * Math.max(r.saved[b], 0) || r.saved[a] < 0.05 * r.took ? [] : [r.said.worst === a];
      });
    assert.deepEqual([told.length, told.filter(Boolean).length], [clear, right]);
  }
});
