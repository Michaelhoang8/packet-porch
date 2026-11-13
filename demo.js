import { checksum } from './core.js';
const join = (...arrays) => {
  const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
  let cursor = 0;
  for (const a of arrays) {
    out.set(a, cursor);
    cursor += a.length;
  }
  return out;
};
const address = (text) => Uint8Array.from(text.split('.').map(Number));
export function ethernet(payload, type = 0x0800, vlan = null) {
  const header = new Uint8Array(vlan === null ? 14 : 18),
    v = new DataView(header.buffer);
  header.set([2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]);
  if (vlan === null) v.setUint16(12, type);
  else {
    v.setUint16(12, 0x8100);
    v.setUint16(14, vlan);
    v.setUint16(16, type);
  }
  return join(header, payload);
}
export function ipv4(
  payload,
  protocol = 6,
  { source = '192.0.2.10', destination = '198.51.100.20', fragment = 0 } = {},
) {
  const header = new Uint8Array(20),
    v = new DataView(header.buffer);
  header[0] = 0x45;
  v.setUint16(2, 20 + payload.length);
  v.setUint16(4, 42);
  v.setUint16(6, fragment);
  header[8] = 64;
  header[9] = protocol;
  header.set(address(source), 12);
  header.set(address(destination), 16);
  v.setUint16(10, checksum(header));
  return join(header, payload);
}
export function tcp({
  sourcePort = 51000,
  destinationPort = 443,
  sequence = 100,
  ack = 0,
  flags = 2,
  payload = new Uint8Array(),
  source = '192.0.2.10',
  destination = '198.51.100.20',
} = {}) {
  const segment = new Uint8Array(20 + payload.length),
    v = new DataView(segment.buffer);
  v.setUint16(0, sourcePort);
  v.setUint16(2, destinationPort);
  v.setUint32(4, sequence);
  v.setUint32(8, ack);
  segment[12] = 0x50;
  segment[13] = flags;
  v.setUint16(14, 32768);
  segment.set(payload, 20);
  const pseudo = join(
    address(source),
    address(destination),
    new Uint8Array([0, 6, segment.length >> 8, segment.length & 255]),
  );
  v.setUint16(16, checksum(join(pseudo, segment)));
  return ethernet(ipv4(segment, 6, { source, destination }));
}
export function udp(
  payload = new Uint8Array([0, 1, 2, 3]),
  sourcePort = 53000,
  destinationPort = 53,
) {
  const data = new Uint8Array(8 + payload.length),
    v = new DataView(data.buffer);
  v.setUint16(0, sourcePort);
  v.setUint16(2, destinationPort);
  v.setUint16(4, data.length);
  data.set(payload, 8);
  return data;
}
export function ipv6UDP() {
  const data = udp(new Uint8Array([1, 2, 3, 4]), 6000, 6001),
    header = new Uint8Array(40),
    v = new DataView(header.buffer);
  header[0] = 0x60;
  v.setUint16(4, data.length);
  header[6] = 17;
  header[7] = 64;
  header.set([0x20, 1, 0xd, 0xb8], 8);
  header[23] = 1;
  header.set([0x20, 1, 0xd, 0xb8], 24);
  header[39] = 2;
  const pseudo = join(header.slice(8, 40), new Uint8Array([0, 0, 0, data.length, 0, 0, 0, 17]));
  new DataView(data.buffer).setUint16(6, checksum(join(pseudo, data)) || 65535);
  return ethernet(join(header, data), 0x86dd);
}
export function writePCAP(records, { little = true, nano = false } = {}) {
  const total = 24 + records.reduce((n, r) => n + 16 + r.bytes.length, 0),
    bytes = new Uint8Array(total),
    v = new DataView(bytes.buffer);
  v.setUint32(0, nano ? 0xa1b23c4d : 0xa1b2c3d4, little);
  v.setUint16(4, 2, little);
  v.setUint16(6, 4, little);
  v.setUint32(16, 65535, little);
  v.setUint32(20, 1, little);
  let cursor = 24;
  for (const r of records) {
    v.setUint32(cursor, r.seconds ?? 1700000000, little);
    v.setUint32(cursor + 4, r.fraction ?? 0, little);
    v.setUint32(cursor + 8, r.bytes.length, little);
    v.setUint32(cursor + 12, r.original ?? r.bytes.length, little);
    bytes.set(r.bytes, cursor + 16);
    cursor += 16 + r.bytes.length;
  }
  return bytes;
}
export function demoCapture() {
  const payload = new TextEncoder().encode('synthetic payload'),
    reverse = {
      source: '198.51.100.20',
      destination: '192.0.2.10',
      sourcePort: 443,
      destinationPort: 51000,
    },
    data = tcp({ sequence: 101, ack: 501, flags: 24, payload }),
    full = tcp(),
    icmp = new Uint8Array([8, 0, 0, 0, 0, 1, 0, 1]);
  new DataView(icmp.buffer).setUint16(2, checksum(icmp));
  const frames = [
    tcp(),
    tcp({ ...reverse, sequence: 500, ack: 101, flags: 18 }),
    tcp({ sequence: 101, ack: 501, flags: 16 }),
    data,
    data,
    tcp({ ...reverse, sequence: 501, ack: 101 + payload.length, flags: 16 }),
    ethernet(ipv4(udp(), 17)),
    ethernet(
      ipv4(udp(new Uint8Array([4, 3, 2, 1]), 53, 53000), 17, {
        source: '198.51.100.20',
        destination: '192.0.2.10',
      }),
    ),
    ipv6UDP(),
    ethernet(ipv4(udp(), 17), 0x0800, 100),
    ethernet(ipv4(new Uint8Array(8), 6, { fragment: 1 })),
    full.slice(0, 34),
    ethernet(ipv4(icmp, 1)),
  ];
  return writePCAP(
    frames.map((bytes, i) => ({
      bytes,
      fraction: i * 25000,
      original: i === 11 ? full.length : bytes.length,
    })),
  );
}
