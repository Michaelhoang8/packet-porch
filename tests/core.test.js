import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePCAP, decodeFrame, checksum, packetsCSV, MAX_PACKETS } from '../core.js';
import { writePCAP, tcp, udp, ipv4, ethernet, ipv6UDP, demoCapture } from '../demo.js';
test('all four classic PCAP byte-order/precision variants preserve exact timestamps', () => {
  for (const little of [true, false])
    for (const nano of [true, false]) {
      const bytes = writePCAP(
          [{ bytes: tcp(), seconds: 1700000000, fraction: nano ? 123456789 : 123456 }],
          { little, nano },
        ),
        r = parsePCAP(bytes);
      assert.equal(r.packets[0].timestampNs, nano ? '1700000000123456789' : '1700000000123456000');
      assert.equal(r.format.endian, little ? 'little' : 'big');
      assert.equal(r.packets[0].source, '192.0.2.10');
      assert.equal(r.packets[0].destinationPort, 443);
    }
});
test('demo decodes protocols, VLANs, fragmentation, truncation, and repeated sequence ranges', () => {
  const r = parsePCAP(demoCapture());
  assert.equal(r.packets.length, 13);
  assert.equal(r.summary.repeatedRanges, 1);
  assert.equal(r.summary.truncated, 1);
  assert.equal(r.packets[8].source, '2001:db8::1');
  assert.equal(r.packets[8].destination, '2001:db8::2');
  assert.deepEqual(r.packets[9].vlans, [100]);
  assert.equal(r.packets[10].fragmented, true);
  assert.equal(r.packets[10].sourcePort, null);
  assert.equal(r.packets[11].valid, false);
  assert.equal(r.packets[12].icmp.type, 8);
  assert.ok(r.packets.filter((p) => p.ipVersion === 4).every((p) => p.ipv4ChecksumValid));
});
test('TCP sequence, ACK, flags, window, and payload length are decoded exactly', () => {
  const p = decodeFrame(
    tcp({ sequence: 0xffffffff, ack: 1234, flags: 25, payload: new Uint8Array(7) }),
  );
  assert.deepEqual(p.tcp, {
    sequence: 4294967295,
    acknowledgment: 1234,
    flags: ['FIN', 'PSH', 'ACK'],
    payloadBytes: 7,
    window: 32768,
  });
});
test('bidirectional conversations aggregate bytes without joining different protocols', () => {
  const a = tcp(),
    b = tcp({
      source: '198.51.100.20',
      destination: '192.0.2.10',
      sourcePort: 443,
      destinationPort: 51000,
    }),
    u = ethernet(ipv4(udp(new Uint8Array(), 51000, 443), 17)),
    r = parsePCAP(writePCAP([{ bytes: a }, { bytes: b }, { bytes: u }]));
  assert.equal(r.flows.length, 2);
  const flow = r.flows.find((f) => f.protocol === 'TCP');
  assert.equal(flow.packets, 2);
  assert.equal(flow.wireBytes, a.length + b.length);
  assert.equal(r.summary.capturedBytes, a.length + b.length + u.length);
});
test('out-of-order records retain order while relative times use the earliest timestamp', () => {
  const r = parsePCAP(
    writePCAP([
      { bytes: tcp(), fraction: 5000 },
      { bytes: tcp(), fraction: 1000 },
      { bytes: tcp(), fraction: 7000 },
    ]),
  );
  assert.equal(r.summary.outOfOrder, 1);
  assert.deepEqual(
    r.packets.map((p) => p.relativeMs),
    [4, 0, 6],
  );
  assert.equal(r.summary.durationNs, '6000000');
  assert.equal(r.flows[0].firstNs, '1700000000001000000');
});
test('IPv6 extensions advance safely and fragments never fabricate transport ports', () => {
  const base = ipv6UDP(),
    frame = new Uint8Array(base.length + 8);
  frame.set(base.slice(0, 54));
  frame[20] = 0;
  new DataView(frame.buffer).setUint16(18, 20);
  frame.set([17, 0, 0, 0, 0, 0, 0, 0], 54);
  frame.set(base.slice(54), 62);
  const p = decodeFrame(frame);
  assert.equal(p.protocol, 'UDP');
  assert.equal(p.sourcePort, 6000);
  frame[20] = 44;
  new DataView(frame.buffer).setUint16(56, 1);
  const fragmented = decodeFrame(frame);
  assert.equal(fragmented.fragmented, true);
  assert.equal(fragmented.sourcePort, null);
  frame[20] = 0;
  frame[55] = 255;
  assert.equal(decodeFrame(frame).valid, false);
});
test('IP total lengths bound transport reads even when Ethernet padding is present', () => {
  const frame = tcp();
  new DataView(frame.buffer).setUint16(16, 20);
  const p = decodeFrame(frame);
  assert.equal(p.valid, false);
  assert.equal(p.sourcePort, null);
  assert.ok(p.warnings.some((w) => w.includes('Truncated TCP')));
  const badUDP = ethernet(ipv4(udp(), 17));
  new DataView(badUDP.buffer).setUint16(38, 1000);
  assert.equal(decodeFrame(badUDP).valid, false);
});
test('repeated sequence range signal excludes ACK-only and incompletely captured data', () => {
  const data = tcp({ sequence: 101, flags: 24, payload: new Uint8Array(20) }),
    short = data.slice(0, data.length - 10),
    ack = tcp({ sequence: 101, flags: 16 });
  const r = parsePCAP(
    writePCAP([{ bytes: ack }, { bytes: ack }, { bytes: short }, { bytes: data }]),
  );
  assert.equal(r.summary.repeatedRanges, 0);
  assert.equal(r.packets[2].ipTruncated, true);
});
test('checksum helper matches independent ones-complement word arithmetic', () => {
  const bytes = Uint8Array.from([
    0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7,
  ]);
  assert.equal(checksum(bytes), 0xb861);
  new DataView(bytes.buffer).setUint16(10, 0xb861);
  assert.equal(checksum(bytes), 0);
});
test('container corruption, unsupported formats, limits, and inconsistent metadata fail clearly', () => {
  const base = writePCAP([{ bytes: tcp() }]);
  for (const mutate of [
    (b) => (b[0] = 0),
    (b) => (b[4] = 3),
    (b) => new DataView(b.buffer).setUint32(20, 113, true),
    (b) => new DataView(b.buffer).setUint32(28, 1000000, true),
    (b) => new DataView(b.buffer).setUint32(32, 65536, true),
    (b) => new DataView(b.buffer).setUint32(36, 1, true),
  ]) {
    const b = base.slice();
    mutate(b);
    assert.throws(() => parsePCAP(b));
  }
  assert.throws(() => parsePCAP(base.slice(0, -1)), /Truncated record body/);
  assert.throws(() => parsePCAP(base.slice(0, 30)), /Truncated record header/);
  const ng = base.slice();
  ng.set([10, 13, 13, 10]);
  assert.throws(() => parsePCAP(ng), /PCAPNG/);
  assert.throws(
    () =>
      parsePCAP(
        writePCAP(Array.from({ length: MAX_PACKETS + 1 }, () => ({ bytes: new Uint8Array() }))),
      ),
    /10,000/,
  );
});
test('empty captures, sliced buffers, and arbitrary malformed frames are bounded and deterministic', () => {
  assert.equal(parsePCAP(writePCAP([])).packets.length, 0);
  const base = demoCapture(),
    padded = new Uint8Array(base.length + 8);
  padded.set(base, 4);
  assert.deepEqual(parsePCAP(padded.subarray(4, -4)), parsePCAP(base));
  let seed = 17;
  for (let length = 0; length < 300; length++) {
    const frame = Uint8Array.from({ length }, () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed >>> 24;
    });
    assert.doesNotThrow(() => decodeFrame(frame));
  }
});
test('CSV exports all selected metadata while leaving the capture unchanged', () => {
  const bytes = demoCapture(),
    copy = bytes.slice(),
    r = parsePCAP(bytes);
  const csv = packetsCSV(r.packets);
  assert.equal(csv.trim().split('\r\n').length, 14);
  assert.ok(csv.includes('"1700000000000000000"'));
  assert.deepEqual(bytes, copy);
});
