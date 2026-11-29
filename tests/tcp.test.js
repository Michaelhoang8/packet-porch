import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseCapture } from '../container.js';
import { analyzeTCP, reassembleObserved, unwrapSequence, tcpOptions } from '../tcp.js';
import { tcp, writePCAP } from '../demo.js';

const text = (value) => new TextEncoder().encode(value);
const client = (sequence, ack = 501, flags = 16, payload = '') =>
  tcp({ sequence, ack, flags, payload: text(payload) });
const server = (sequence, ack, flags = 16, payload = '') =>
  tcp({
    source: '198.51.100.20',
    destination: '192.0.2.10',
    sourcePort: 443,
    destinationPort: 51000,
    sequence,
    ack,
    flags,
    payload: text(payload),
  });
const handshake = () => [client(100, 0, 2), server(500, 101, 18), client(101)];
function analyze(frames) {
  const raw = writePCAP(
    frames.map((bytes, i) => ({
      bytes,
      seconds: 1700000000 + Math.floor(i / 1000),
      fraction: (i % 1000) * 1000,
    })),
  );
  return { raw, ...analyzeTCP(parseCapture(raw), raw) };
}

test('real controlled capture reconstructs sender payload hashes and observed flow-control/reset evidence', () => {
  const raw = readFileSync(new URL('../captures/local-tcp.pcapng', import.meta.url));
  const source = JSON.parse(
    readFileSync(new URL('../captures/provenance.json', import.meta.url), 'utf8'),
  );
  const result = analyzeTCP(parseCapture(raw), raw);
  assert.equal(result.connections.length, 3);
  assert.deepEqual(
    result.connections.map((connection) => connection.state),
    ['CLOSED', 'CLOSED', 'RESET'],
  );
  assert.equal(result.events.filter((event) => event.type === 'zero-window').length, 3);
  assert.equal(result.events.filter((event) => event.type === 'reset').length, 1);
  for (const scenario of source.scenarios.filter((item) => item.payload_sha256)) {
    const connection = result.connections.find((item) =>
      item.endpoints.some((endpoint) => endpoint.endsWith(':' + scenario.port)),
    );
    const direction = connection.endpoints[0].endsWith(':' + scenario.port) ? 1 : 0;
    const bytes = reassembleObserved(connection, direction, raw).bytes;
    assert.equal(bytes.length, scenario.payload_bytes);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), scenario.payload_sha256);
  }
});

test('SYN/FIN consume sequence space, complete handshake and orderly close bind exact evidence IDs', () => {
  const result = analyze([
    ...handshake(),
    client(101, 501, 24, 'abc'),
    server(501, 104),
    client(104, 501, 17),
    server(501, 105, 17),
    client(105, 502),
  ]);
  const connection = result.connections[0];
  assert.equal(connection.state, 'CLOSED');
  assert.deepEqual(
    result.events.find((event) => event.type === 'handshake').evidencePacketIds,
    [1, 2, 3],
  );
  assert.equal(connection.rttSamples.length, 1);
  assert.deepEqual(
    [connection.rttSamples[0].sentPacketId, connection.rttSamples[0].ackPacketId],
    [4, 5],
  );
  assert.equal(connection.rttSamples[0].milliseconds, 1);
});

test('identical overlapping observations do not become definitive retransmissions or ACK elapsed samples', () => {
  const result = analyze([
    ...handshake(),
    client(101, 501, 24, 'abc'),
    client(101, 501, 24, 'abc'),
    server(501, 104),
  ]);
  const connection = result.connections[0];
  assert.equal(connection.rttSamples.length, 0);
  const event = result.events.find((item) => item.type === 'overlap-identical');
  assert.deepEqual(event.evidencePacketIds, [4, 5]);
  assert.equal(connection.directions[0].uniquePayloadBytes, 3);
  assert.equal(
    new TextDecoder().decode(reassembleObserved(connection, 0, result.raw).bytes),
    'abc',
  );
});

test('conflicting overlap preserves both packet IDs and refuses ambiguous stream export', () => {
  const result = analyze([
    ...handshake(),
    client(101, 501, 24, 'abc'),
    client(102, 501, 24, 'X'),
    server(501, 104),
  ]);
  assert.deepEqual(
    result.events.find((item) => item.type === 'overlap-conflict').evidencePacketIds,
    [4, 5],
  );
  assert.equal(result.connections[0].rttSamples.length, 0);
  assert.throws(() => reassembleObserved(result.connections[0], 0, result.raw), /conflicts/);
});

test('partial identical overlap extends unique coverage without counting bytes twice', () => {
  const result = analyze([
    ...handshake(),
    client(101, 501, 24, 'abc'),
    client(102, 501, 24, 'bcde'),
  ]);
  assert.equal(result.connections[0].directions[0].uniquePayloadBytes, 5);
  assert.equal(
    new TextDecoder().decode(reassembleObserved(result.connections[0], 0, result.raw).bytes),
    'abcde',
  );
});

test('sequence gaps refuse reconstruction until earlier-sequence bytes fill the observed hole', () => {
  const missing = [...handshake(), client(101, 501, 24, 'abc'), client(110, 501, 24, 'X')];
  const first = analyze(missing);
  assert.ok(first.events.some((item) => item.type === 'sequence-gap'));
  assert.throws(() => reassembleObserved(first.connections[0], 0, first.raw), /gaps/);
  const filled = analyze([...missing, client(104, 501, 24, '123456')]);
  assert.ok(filled.events.some((item) => item.type === 'earlier-sequence'));
  assert.equal(
    new TextDecoder().decode(reassembleObserved(filled.connections[0], 0, filled.raw).bytes),
    'abc123456X',
  );
});

test('32-bit wrapping is unwrapped near the observed sequence high-water mark', () => {
  assert.equal(unwrapSequence(3, 4294967299), 4294967299);
  const result = analyze([
    client(0xfffffffc, 0, 2),
    server(500, 0xfffffffd, 18),
    client(0xfffffffd),
    client(0xfffffffd, 501, 24, 'abcdef'),
    server(501, 3),
  ]);
  assert.equal(result.byPacket[5].relativeAcknowledgment, 7);
  assert.equal(result.connections[0].rttSamples.length, 1);
  assert.equal(
    new TextDecoder().decode(reassembleObserved(result.connections[0], 0, result.raw).bytes),
    'abcdef',
  );
});

test('observed reset and a later SYN split connection epochs despite identical endpoint pairs', () => {
  const result = analyze([
    ...handshake(),
    server(501, 101, 20),
    client(900, 0, 2),
    server(700, 901, 18),
    client(901, 701),
  ]);
  assert.equal(result.connections.length, 2);
  assert.deepEqual(
    result.connections.map((connection) => connection.state),
    ['RESET', 'ESTABLISHED'],
  );
  assert.equal(result.connections[1].epoch, 2);
  assert.equal(result.byPacket[5].relativeSequence, 0);
});

test('same or backward capture clocks never create positive ACK elapsed evidence', () => {
  const frames = [...handshake(), client(101, 501, 24, 'abc'), server(501, 104)];
  for (const fraction of [3000, 2000]) {
    const raw = writePCAP(
      frames.map((bytes, i) => ({ bytes, fraction: i === 4 ? fraction : i * 1000 })),
    );
    assert.equal(analyzeTCP(parseCapture(raw), raw).connections[0].rttSamples.length, 0);
  }
});

test('incompletely captured data cannot produce reassembly or unambiguous ACK elapsed evidence', () => {
  const full = client(101, 501, 24, 'abcdef'),
    frames = [...handshake(), full.subarray(0, full.length - 3), server(501, 107)];
  const result = analyze(frames);
  assert.ok(result.events.some((event) => event.type === 'capture-truncation'));
  assert.equal(result.connections[0].rttSamples.length, 0);
  assert.throws(() => reassembleObserved(result.connections[0], 0, result.raw), /truncation/);
});

function withOptions(frame, options, window = 4096) {
  assert.equal(options.length % 4, 0);
  const bytes = new Uint8Array(frame.length + options.length);
  bytes.set(frame.subarray(0, 54));
  bytes.set(options, 54);
  bytes.set(frame.subarray(54), 54 + options.length);
  const view = new DataView(bytes.buffer);
  view.setUint16(16, bytes.length - 14);
  view.setUint16(48, window);
  bytes[46] = ((20 + options.length) / 4) << 4;
  return bytes;
}

test('window scaling requires negotiation in both SYNs and never scales the SYN itself', () => {
  const scale = (value) => new Uint8Array([3, 3, value, 0]);
  for (const peerOffers of [true, false]) {
    const result = analyze([
      withOptions(client(100, 0, 2), scale(3)),
      withOptions(server(500, 101, 18), peerOffers ? scale(2) : new Uint8Array()),
      withOptions(client(101), new Uint8Array(), 100),
      withOptions(server(501, 101), new Uint8Array(), 80),
    ]);
    assert.equal(result.byPacket[1].scaledWindow, null);
    assert.equal(result.byPacket[2].scaledWindow, null);
    assert.equal(result.byPacket[3].scaledWindow, peerOffers ? 800 : null);
    assert.equal(result.byPacket[4].scaledWindow, peerOffers ? 320 : null);
  }
  const raw = writePCAP([{ bytes: withOptions(client(100, 0, 2), scale(15)) }]);
  const options = tcpOptions(parseCapture(raw).packets[0], raw);
  assert.equal(options.windowScale, 14);
  assert.match(options.warnings[0], /maximum 14/);
});

test('malformed TCP option length is bounded and reported without invalid memory reads', () => {
  for (const options of [
    [3, 1, 1, 1],
    [8, 10, 0, 0],
    [1, 1, 1, 3],
  ]) {
    const raw = writePCAP([{ bytes: withOptions(client(100, 0, 2), new Uint8Array(options)) }]);
    assert.equal(tcpOptions(parseCapture(raw).packets[0], raw).warnings.length, 1);
  }
});

test('repeated opening SYN stays in its epoch; section, interface and VLAN isolate observations', () => {
  const result = analyze([client(100, 0, 2), ...handshake()]);
  assert.equal(result.connections.length, 1);
  assert.equal(result.connections[0].handshake.syn, 1);
  const raw = writePCAP([0, 1, 2, 3].map(() => ({ bytes: client(100, 0, 2) })));
  const capture = parseCapture(raw);
  capture.packets[1].section = 1;
  capture.packets[2].interfaceId = 1;
  capture.packets[3].vlans = [{ id: 42 }];
  assert.equal(analyzeTCP(capture, raw).connections.length, 4);
});

test('bounded overlap work disables affected stream export and later ACK inference', () => {
  const frames = [...handshake()];
  for (let i = 0; i < 2100; i++) frames.push(client(101 + i, 501, 24, 'x'));
  frames.push(server(501, 2201));
  const result = analyze(frames);
  assert.equal(result.analysisLimited, true);
  assert.equal(result.comparisons, result.comparisonLimit + 1);
  assert.equal(result.connections[0].analysisLimited, true);
  assert.equal(result.connections[0].rttSamples.length, 0);
  assert.throws(
    () => reassembleObserved(result.connections[0], 0, result.raw),
    /incomplete analysis/,
  );
});

test('truncated overlapping observation invalidates previously pending ACK elapsed attribution', () => {
  const full = client(101, 501, 24, 'abc');
  const result = analyze([
    ...handshake(),
    full,
    full.subarray(0, full.length - 2),
    server(501, 104),
  ]);
  assert.equal(result.connections[0].rttSamples.length, 0);
  assert.ok(result.events.some((event) => event.type === 'capture-truncation'));
  const reversed = analyze([
    ...handshake(),
    full.subarray(0, full.length - 2),
    full,
    server(501, 104),
  ]);
  assert.equal(reversed.connections[0].rttSamples.length, 0);
});

test('handshake ACK outside observed receive window is excluded; reset epochs stay terminal', () => {
  const inside = analyze([client(100, 0, 2), server(500, 101, 18), client(9999)]);
  assert.equal(inside.connections[0].state, 'ESTABLISHED');
  const mismatched = analyze([client(100, 0, 2), server(500, 101, 18), client(0x80000000)]);
  assert.equal(mismatched.connections[0].state, 'SYN_ACK_SEEN');
  assert.equal(mismatched.connections[0].handshake.ack, null);
  const reset = analyze([
    client(100, 0, 2),
    server(500, 101, 18),
    server(501, 101, 20),
    client(101),
  ]);
  assert.equal(reset.connections[0].state, 'RESET');
  assert.equal(reset.connections[0].handshake.ack, null);
  assert.equal(reset.events.filter((event) => event.type === 'handshake').length, 0);
});

test('mixed equal and conflicting overlap counts each observed byte category', () => {
  const result = analyze([
    ...handshake(),
    client(101, 501, 24, 'abc'),
    client(101, 501, 24, 'aXc'),
  ]);
  assert.equal(result.connections[0].directions[0].conflictBytes, 1);
  assert.equal(result.connections[0].directions[0].duplicateBytes, 2);
  assert.throws(() => reassembleObserved(result.connections[0], 0, result.raw), /conflicts/);
});
