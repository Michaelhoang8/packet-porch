export const MAX_BYTES = 8 * 1024 * 1024,
  MAX_PACKETS = 10000;
const protocols = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' };
const hex = (n, width = 2) => n.toString(16).padStart(width, '0');
export function checksum(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) sum += (bytes[i] << 8) + (bytes[i + 1] || 0);
  while (sum >>> 16) sum = (sum & 65535) + (sum >>> 16);
  return ~sum & 65535;
}
function ipv6(bytes) {
  const words = [];
  for (let i = 0; i < 16; i += 2) words.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  let best = -1,
    length = 0;
  for (let i = 0; i < 8; ) {
    if (words[i] !== '0') {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && words[j] === '0') j++;
    if (j - i > length) {
      best = i;
      length = j - i;
    }
    i = j;
  }
  if (length < 2) return words.join(':');
  return words.slice(0, best).join(':') + '::' + words.slice(best + length).join(':');
}
export function decodeFrame(bytes) {
  const out = {
    protocol: 'Ethernet',
    source: null,
    destination: null,
    sourcePort: null,
    destinationPort: null,
    vlans: [],
    warnings: [],
    valid: true,
    fragmented: false,
    tcp: null,
    udp: null,
  };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let available = bytes.length;
  const need = (offset, length, label) => {
    if (offset < 0 || offset + length > available) throw Error(`Truncated ${label}.`);
  };
  try {
    need(0, 14, 'Ethernet header');
    out.destinationMAC = [...bytes.slice(0, 6)].map((b) => hex(b)).join(':');
    out.sourceMAC = [...bytes.slice(6, 12)].map((b) => hex(b)).join(':');
    let type = view.getUint16(12),
      offset = 14;
    while (type === 0x8100 || type === 0x88a8) {
      if (out.vlans.length >= 4) throw Error('VLAN nesting exceeds four tags.');
      need(offset, 4, 'VLAN tag');
      out.vlans.push(view.getUint16(offset) & 4095);
      type = view.getUint16(offset + 2);
      offset += 4;
    }
    out.etherType = '0x' + hex(type, 4);
    let next, end;
    if (type === 0x0800) {
      need(offset, 20, 'IPv4 header');
      if (bytes[offset] >>> 4 !== 4) throw Error('Invalid IPv4 version.');
      const header = (bytes[offset] & 15) * 4,
        total = view.getUint16(offset + 2);
      if (header < 20 || total < header) throw Error('Invalid IPv4 header or total length.');
      need(offset, header, 'IPv4 options');
      out.ipVersion = 4;
      out.protocol = 'IPv4';
      out.source = [...bytes.slice(offset + 12, offset + 16)].join('.');
      out.destination = [...bytes.slice(offset + 16, offset + 20)].join('.');
      out.ttl = bytes[offset + 8];
      next = bytes[offset + 9];
      out.ipv4ChecksumValid = checksum(bytes.slice(offset, offset + header)) === 0;
      if (!out.ipv4ChecksumValid)
        out.warnings.push('IPv4 header checksum mismatch (capture offload may affect checksums).');
      const fragment = view.getUint16(offset + 6);
      out.fragmented = (fragment & 0x3fff) !== 0;
      end = offset + total;
      out.ipTruncated = end > bytes.length;
      if (out.ipTruncated) out.warnings.push('IP datagram extends beyond captured bytes.');
      available = Math.min(end, bytes.length);
      offset += header;
    } else if (type === 0x86dd) {
      need(offset, 40, 'IPv6 header');
      if (bytes[offset] >>> 4 !== 6) throw Error('Invalid IPv6 version.');
      out.ipVersion = 6;
      out.protocol = 'IPv6';
      out.source = ipv6(bytes.slice(offset + 8, offset + 24));
      out.destination = ipv6(bytes.slice(offset + 24, offset + 40));
      out.ttl = bytes[offset + 7];
      next = bytes[offset + 6];
      const payload = view.getUint16(offset + 4);
      end = offset + 40 + payload;
      if (!payload && next !== 59)
        throw Error('IPv6 zero-length payload/jumbograms are not decoded.');
      out.ipTruncated = end > bytes.length;
      if (out.ipTruncated) out.warnings.push('IP datagram extends beyond captured bytes.');
      available = Math.min(end, bytes.length);
      offset += 40;
      let extensions = 0;
      while ([0, 43, 44, 51, 60].includes(next)) {
        if (++extensions > 8) throw Error('IPv6 extension chain exceeds eight headers.');
        need(offset, 2, 'IPv6 extension header');
        const kind = next;
        next = bytes[offset];
        let length;
        if (kind === 44) {
          length = 8;
          need(offset, length, 'IPv6 fragment header');
          const fragment = view.getUint16(offset + 2);
          out.fragmented = (fragment & 0xfff9) !== 0;
        } else length = kind === 51 ? (bytes[offset + 1] + 2) * 4 : (bytes[offset + 1] + 1) * 8;
        need(offset, length, 'IPv6 extension body');
        offset += length;
        if (out.fragmented) break;
      }
    } else {
      out.protocol = type === 0x0806 ? 'ARP' : `EtherType ${out.etherType}`;
      return out;
    }
    out.protocol = protocols[next] || `IP ${next}`;
    if (out.fragmented) {
      out.warnings.push('Fragmented datagram: transport decoding skipped; no reassembly.');
      return out;
    }
    if (next === 50) {
      out.protocol = 'ESP';
      out.warnings.push('Encrypted ESP payload is not decoded.');
      return out;
    }
    if (next === 59) {
      out.protocol = 'No next header';
      return out;
    }
    if (next === 6) {
      need(offset, 20, 'TCP header');
      const header = (bytes[offset + 12] >>> 4) * 4;
      if (header < 20 || offset + header > end) throw Error('Invalid TCP header length.');
      need(offset, header, 'TCP options');
      out.transportOffset = offset;
      out.payloadOffset = offset + header;
      out.capturedPayloadBytes = Math.max(0, available - offset - header);
      out.sourcePort = view.getUint16(offset);
      out.destinationPort = view.getUint16(offset + 2);
      const flags = bytes[offset + 13];
      out.tcp = {
        sequence: view.getUint32(offset + 4),
        acknowledgment: view.getUint32(offset + 8),
        flags: ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR'].filter(
          (_, i) => flags & (1 << i),
        ),
        payloadBytes: end - offset - header,
        window: view.getUint16(offset + 14),
      };
    } else if (next === 17) {
      need(offset, 8, 'UDP header');
      const length = view.getUint16(offset + 4);
      if (length < 8 || offset + length > end) throw Error('Invalid UDP length.');
      out.sourcePort = view.getUint16(offset);
      out.destinationPort = view.getUint16(offset + 2);
      out.udp = { length, payloadBytes: length - 8 };
    } else if (next === 1 || next === 58) {
      need(offset, 4, 'ICMP header');
      out.icmp = { type: bytes[offset], code: bytes[offset + 1] };
    }
  } catch (error) {
    out.valid = false;
    out.warnings.push(error.message);
  }
  return out;
}
export function parsePCAP(input) {
  const bytes =
    input instanceof Uint8Array
      ? input
      : input instanceof ArrayBuffer
        ? new Uint8Array(input)
        : null;
  if (!bytes || bytes.length < 24 || bytes.length > MAX_BYTES)
    throw Error('Provide a classic PCAP file from 24 bytes to 8 MB.');
  const magic = [...bytes.slice(0, 4)].map((b) => hex(b)).join(''),
    formats = {
      d4c3b2a1: [true, false],
      a1b2c3d4: [false, false],
      '4d3cb2a1': [true, true],
      a1b23c4d: [false, true],
    };
  if (!Object.hasOwn(formats, magic))
    throw Error(
      magic === '0a0d0d0a'
        ? 'PCAPNG is not supported. Export a classic Ethernet PCAP first.'
        : 'Unknown PCAP magic.',
    );
  const [little, nano] = formats[magic],
    view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength),
    u32 = (offset) => view.getUint32(offset, little);
  if (view.getUint16(4, little) !== 2 || view.getUint16(6, little) !== 4)
    throw Error('Only PCAP version 2.4 is supported.');
  const snaplen = u32(16);
  if (snaplen < 1 || snaplen > 16 * 1024 * 1024)
    throw Error('Invalid or unsupported snapshot length.');
  if (u32(20) !== 1) throw Error('Only plain Ethernet LINKTYPE 1 captures are supported.');
  const packets = [];
  let offset = 24,
    previous = null,
    outOfOrder = 0,
    min = null,
    max = null;
  while (offset < bytes.length) {
    if (packets.length >= MAX_PACKETS) throw Error('Captures are limited to 10,000 packets.');
    if (bytes.length - offset < 16) throw Error(`Truncated record header at byte ${offset}.`);
    const seconds = u32(offset),
      fraction = u32(offset + 4),
      captured = u32(offset + 8),
      original = u32(offset + 12);
    if (
      fraction >= (nano ? 1e9 : 1e6) ||
      captured > snaplen ||
      captured > original ||
      original > 16 * 1024 * 1024
    )
      throw Error(`Invalid packet metadata at byte ${offset}.`);
    offset += 16;
    if (offset + captured > bytes.length) throw Error(`Truncated record body at byte ${offset}.`);
    const timestamp = BigInt(seconds) * 1000000000n + BigInt(fraction) * (nano ? 1n : 1000n);
    if (previous !== null && timestamp < previous) outOfOrder++;
    previous = timestamp;
    min = min === null || timestamp < min ? timestamp : min;
    max = max === null || timestamp > max ? timestamp : max;
    const packet = {
      id: packets.length + 1,
      timestampNs: String(timestamp),
      dataOffset: offset,
      capturedBytes: captured,
      wireBytes: original,
      truncated: captured < original,
      ...decodeFrame(bytes.subarray(offset, offset + captured)),
    };
    packets.push(packet);
    offset += captured;
  }
  const flowMap = new Map(),
    seenRanges = new Set();
  for (const packet of packets) {
    packet.relativeMs = min === null ? 0 : Number(BigInt(packet.timestampNs) - min) / 1e6;
    packet.repeatedRange = false;
    if (!packet.source || !packet.destination) continue;
    const endpoint = (ip, port) => (port === null ? ip : `[${ip}]:${port}`),
      a = endpoint(packet.source, packet.sourcePort),
      b = endpoint(packet.destination, packet.destinationPort),
      endpoints = [a, b].sort(),
      key = JSON.stringify([packet.protocol, ...endpoints]);
    packet.flowKey = key;
    if (!flowMap.has(key))
      flowMap.set(key, {
        key,
        protocol: packet.protocol,
        endpoints,
        packets: 0,
        wireBytes: 0,
        capturedBytes: 0,
        firstNs: packet.timestampNs,
        lastNs: packet.timestampNs,
        repeatedRanges: 0,
      });
    const flow = flowMap.get(key);
    flow.packets++;
    flow.wireBytes += packet.wireBytes;
    flow.capturedBytes += packet.capturedBytes;
    if (BigInt(packet.timestampNs) < BigInt(flow.firstNs)) flow.firstNs = packet.timestampNs;
    if (BigInt(packet.timestampNs) > BigInt(flow.lastNs)) flow.lastNs = packet.timestampNs;
    if (packet.tcp?.payloadBytes > 0 && packet.valid && !packet.truncated && !packet.ipTruncated) {
      const signature = JSON.stringify([a, b, packet.tcp.sequence, packet.tcp.payloadBytes]);
      packet.repeatedRange = seenRanges.has(signature);
      seenRanges.add(signature);
      if (packet.repeatedRange) flow.repeatedRanges++;
    }
  }
  const flows = [...flowMap.values()].sort(
    (a, b) => b.packets - a.packets || a.key.localeCompare(b.key),
  );
  return {
    format: {
      endian: little ? 'little' : 'big',
      precision: nano ? 'nanoseconds' : 'microseconds',
      snaplen,
      linkType: 1,
    },
    packets,
    flows,
    summary: {
      packets: packets.length,
      flows: flows.length,
      wireBytes: packets.reduce((s, p) => s + p.wireBytes, 0),
      capturedBytes: packets.reduce((s, p) => s + p.capturedBytes, 0),
      truncated: packets.filter((p) => p.truncated).length,
      diagnostics: packets.filter((p) => p.warnings.length).length,
      invalid: packets.filter((p) => !p.valid).length,
      outOfOrder,
      repeatedRanges: packets.filter((p) => p.repeatedRange).length,
      durationNs: min === null ? '0' : String(max - min),
    },
  };
}
export function packetsCSV(packets) {
  const rows = [
    [
      'packet',
      'timestamp_ns',
      'relative_ms',
      'protocol',
      'source',
      'source_port',
      'destination',
      'destination_port',
      'captured_bytes',
      'wire_bytes',
      'truncated',
      'repeated_range',
      'diagnostics',
    ],
    ...packets.map((p) => [
      p.id,
      p.timestampNs,
      p.relativeMs,
      p.protocol,
      p.source,
      p.sourcePort,
      p.destination,
      p.destinationPort,
      p.capturedBytes,
      p.wireBytes,
      p.truncated,
      p.repeatedRange,
      p.warnings.join(' | '),
    ]),
  ];
  return (
    rows
      .map((row) => row.map((v) => '"' + String(v ?? '').replaceAll('"', '""') + '"').join(','))
      .join('\r\n') + '\r\n'
  );
}
