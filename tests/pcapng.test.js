import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseCapture, compareTime } from '../container.js';
import { demoCapture, tcp } from '../demo.js';

function words(values, little = true) {
  const bytes = new Uint8Array(values.length * 4),
    view = new DataView(bytes.buffer);
  values.forEach((value, index) => view.setUint32(index * 4, value, little));
  return bytes;
}
function join(...parts) {
  const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.length;
  }
  return bytes;
}
function block(type, body, little = true) {
  assert.equal(body.length % 4, 0);
  return join(words([type, body.length + 12], little), body, words([body.length + 12], little));
}
function option(code, value, little = true) {
  const bytes = new Uint8Array(4 + Math.ceil(value.length / 4) * 4),
    view = new DataView(bytes.buffer);
  view.setUint16(0, code, little);
  view.setUint16(2, value.length, little);
  bytes.set(value, 4);
  return bytes;
}
function section(little = true, declared = -1n) {
  const body = new Uint8Array(16),
    view = new DataView(body.buffer);
  view.setUint32(0, 0x1a2b3c4d, little);
  view.setUint16(4, 1, little);
  view.setBigInt64(8, declared, little);
  return block(0x0a0d0d0a, body, little);
}
function descriptor(little = true, extras = new Uint8Array(), snaplen = 65535, linkType = 1) {
  const header = new Uint8Array(8),
    view = new DataView(header.buffer);
  view.setUint16(0, linkType, little);
  view.setUint32(4, snaplen, little);
  return block(1, join(header, extras), little);
}
function enhanced(frame = tcp(), little = true, ticks = 1700000000123456n, interfaceId = 0) {
  const padded = new Uint8Array(Math.ceil(frame.length / 4) * 4);
  padded.set(frame);
  return block(
    6,
    join(
      words(
        [
          interfaceId,
          Number(ticks >> 32n),
          Number(ticks & 0xffffffffn),
          frame.length,
          frame.length,
        ],
        little,
      ),
      padded,
    ),
    little,
  );
}

test('real classic and PCAPNG captures agree on all 989 packets and preserve offsets', () => {
  const classic = parseCapture(
    readFileSync(new URL('../captures/local-tcp.pcap', import.meta.url)),
  );
  const raw = readFileSync(new URL('../captures/local-tcp.pcapng', import.meta.url)),
    generic = parseCapture(raw);
  assert.equal(generic.packets.length, 989);
  assert.equal(generic.container, 'PCAPNG');
  assert.deepEqual(generic.summary, classic.summary);
  for (let i = 0; i < 989; i++) {
    for (const field of [
      'timestampNs',
      'source',
      'destination',
      'sourcePort',
      'destinationPort',
      'capturedBytes',
      'wireBytes',
    ])
      assert.deepEqual(generic.packets[i][field], classic.packets[i][field]);
    assert.deepEqual(generic.packets[i].tcp, classic.packets[i].tcp);
    assert.equal(raw[generic.packets[i].dataOffset + 12], 8);
  }
});

test('PCAPNG mixed endian sections reset interfaces and preserve exact binary timestamps', () => {
  const offset = new Uint8Array(8);
  new DataView(offset.buffer).setBigInt64(0, -1n, true);
  const opts = join(
    option(9, new Uint8Array([128 + 30])),
    option(14, offset),
    option(0, new Uint8Array()),
  );
  const raw = join(
    section(),
    descriptor(true, opts),
    enhanced(tcp(), true, 1n),
    section(false),
    descriptor(false),
    enhanced(tcp(), false),
  );
  const result = parseCapture(raw);
  assert.equal(result.sections, 2);
  assert.equal(result.interfaces.length, 2);
  assert.equal(result.flows.length, 2);
  assert.equal(result.packets[0].timestampNs, '-1000000000');
  assert.equal(result.packets[0].timestampExact.denominator, '1073741824');
  assert.equal(result.packets[1].timestampNs, '1700000000123456000');
  assert.equal(compareTime(result.packets[0].timestampExact, result.packets[1].timestampExact), -1);
});

test('interface identity separates duplicate observations of the same endpoint pair', () => {
  const raw = join(
    section(),
    descriptor(),
    descriptor(),
    enhanced(),
    enhanced(tcp(), true, 1700000000123456n, 1),
  );
  const result = parseCapture(raw);
  assert.equal(result.summary.flows, 2);
  assert.notEqual(result.packets[0].flowKey, result.packets[1].flowKey);
});

test('Simple Packet Blocks retain bytes and never invent timestamps', () => {
  const frame = tcp(),
    padded = new Uint8Array(Math.ceil(frame.length / 4) * 4);
  padded.set(frame);
  const raw = join(section(), descriptor(), block(3, join(words([frame.length]), padded)));
  const result = parseCapture(raw);
  assert.equal(result.packets[0].timestampNs, null);
  assert.equal(result.packets[0].relativeMs, null);
  assert.equal(result.summary.untimed, 1);
  assert.match(result.packets[0].warnings[0], /no timestamp/);
});

test('supported cooked/raw link headers preserve payload offsets without fabricated MAC addresses', () => {
  const ethernet = tcp({ payload: new Uint8Array([1, 2, 3]) }),
    ip = ethernet.subarray(14);
  for (const type of [101, 113, 276]) {
    const prefix = new Uint8Array(type === 101 ? 0 : type === 113 ? 16 : 20);
    if (prefix.length) new DataView(prefix.buffer).setUint16(type === 113 ? 14 : 0, 0x0800);
    const raw = join(
      section(),
      descriptor(true, new Uint8Array(), 65535, type),
      enhanced(join(prefix, ip)),
    );
    const packet = parseCapture(raw).packets[0];
    assert.equal(packet.protocol, 'TCP');
    assert.equal(packet.sourceMAC, undefined);
    assert.deepEqual(
      [
        ...raw.subarray(
          packet.dataOffset + packet.payloadOffset,
          packet.dataOffset + packet.payloadOffset + 3,
        ),
      ],
      [1, 2, 3],
    );
  }
});

test('unknown link and block types stay explicit and decryption secret contents are not extracted', () => {
  const raw = join(
    section(),
    descriptor(true, new Uint8Array(), 65535, 999),
    block(10, words([123])),
    enhanced(),
  );
  const result = parseCapture(raw);
  assert.equal(result.packets[0].protocol, 'Undecoded');
  assert.equal(result.packets[0].valid, false);
  assert.equal(result.skippedBlocks, 1);
  assert.match(result.notices[0], /Secrets/);
  assert.equal(parseCapture(demoCapture()).packets.length, 13);
});

test('declared section boundaries, trailers, interfaces and options reject malformed containers', () => {
  const good = join(section(), descriptor(), enhanced());
  for (const offset of [4, 24, 32, 44, 52, 56]) {
    const bad = good.slice();
    bad[offset] ^= 0xff;
    assert.throws(() => parseCapture(bad), `mutation at${offset}`);
  }
  assert.throws(() => parseCapture(join(section(), enhanced())), /undefined interface/);
  assert.throws(
    () => parseCapture(join(section(), descriptor(true, option(9, new Uint8Array([6]))))),
    /end marker/,
  );
  const duplicate = join(
    option(9, new Uint8Array([6])),
    option(9, new Uint8Array([9])),
    option(0, new Uint8Array()),
  );
  assert.throws(() => parseCapture(join(section(), descriptor(true, duplicate))), /singleton/);
  assert.throws(() => parseCapture(join(section(true, 0n), descriptor())), /declared section/);
  assert.throws(() => parseCapture(good.subarray(0, good.length - 1)), /block length/);
});

test('PCAPNG file, packet, section, interface, block and option budgets fail explicitly', () => {
  assert.throws(() => parseCapture(new Uint8Array(8 * 1024 * 1024 + 1)), /8 MB/);
  assert.throws(
    () => parseCapture(join(...Array.from({ length: 65 }, () => section()))),
    /64 sections/,
  );
  assert.throws(
    () => parseCapture(join(section(), ...Array.from({ length: 1025 }, () => descriptor()))),
    /1,024 interfaces/,
  );
  assert.throws(
    () =>
      parseCapture(
        join(section(), descriptor(), ...Array.from({ length: 10001 }, () => enhanced())),
      ),
    /10,000 packets/,
  );
  assert.throws(
    () =>
      parseCapture(
        join(section(), ...Array.from({ length: 50000 }, () => block(123, new Uint8Array()))),
      ),
    /50,000 blocks/,
  );
  const options = join(
    ...Array.from({ length: 1025 }, () => option(123, new Uint8Array())),
    option(0, new Uint8Array()),
  );
  assert.throws(() => parseCapture(join(section(), descriptor(true, options))), /1,024 options/);
});

test('PCAPNG preserves text as inert metadata and rejects invalid snaplen and trailing options', () => {
  const name = '<img src=x onerror=alert(1)>';
  const opts = join(option(2, new TextEncoder().encode(name)), option(0, new Uint8Array()));
  assert.equal(parseCapture(join(section(), descriptor(true, opts))).interfaces[0].name, name);
  assert.throws(
    () => parseCapture(join(section(), descriptor(true, new Uint8Array(), 16777217))),
    /snaplen/,
  );
  assert.throws(
    () => parseCapture(join(section(), descriptor(true, new Uint8Array(), 1), enhanced())),
    /packet lengths/,
  );
  assert.throws(
    () =>
      parseCapture(
        join(section(), descriptor(true, join(option(0, new Uint8Array()), words([1])))),
      ),
    /end-of-options/,
  );
  const exactSection = join(descriptor(), enhanced());
  assert.equal(
    parseCapture(join(section(true, BigInt(exactSection.length)), exactSection)).packets.length,
    1,
  );
});
