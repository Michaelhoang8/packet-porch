import { parsePCAP, decodeFrame, MAX_BYTES, MAX_PACKETS } from './core.js';

const MAX_BLOCKS = 50000,
  MAX_INTERFACES = 1024,
  MAX_SECTIONS = 64;
const NS = 1000000000n;
const align = (length) => Math.ceil(length / 4) * 4;

function floorDivide(numerator, denominator) {
  const quotient = numerator / denominator,
    remainder = numerator % denominator;
  return quotient - (remainder < 0n ? 1n : 0n);
}

export function compareTime(a, b) {
  const left = BigInt(a.numerator) * BigInt(b.denominator);
  const right = BigInt(b.numerator) * BigInt(a.denominator);
  return left < right ? -1 : left > right ? 1 : 0;
}

function options(bytes, view, start, end, little) {
  const entries = [];
  let offset = start;
  while (offset < end) {
    if (offset + 4 > end) throw Error('Truncated PCAPNG option header.');
    const code = view.getUint16(offset, little),
      length = view.getUint16(offset + 2, little);
    offset += 4;
    if (code === 0) {
      if (length !== 0 || bytes.subarray(offset, end).some((value) => value !== 0))
        throw Error('Invalid PCAPNG end-of-options.');
      return entries;
    }
    if (entries.length >= 1024) throw Error('PCAPNG block exceeds 1,024 options.');
    if (offset + align(length) > end) throw Error('PCAPNG option exceeds its block.');
    entries.push({ code, bytes: bytes.subarray(offset, offset + length) });
    offset += align(length);
  }
  if (entries.length) throw Error('PCAPNG options require an end marker.');
  return entries;
}

function singleton(entries, code, length = null) {
  const matches = entries.filter((entry) => entry.code === code);
  if (
    matches.length > 1 ||
    (matches.length && length !== null && matches[0].bytes.length !== length)
  )
    throw Error(`Invalid singleton PCAPNG option ${code}.`);
  return matches[0]?.bytes;
}

function decodeLink(bytes, linkType) {
  if (linkType === 1) return { ...decodeFrame(bytes), linkHeaderBytes: 14 };
  const length = linkType === 113 ? 16 : linkType === 276 ? 20 : linkType === 101 ? 0 : null;
  if (length === null || bytes.length < length)
    return {
      protocol: 'Undecoded',
      source: null,
      destination: null,
      sourcePort: null,
      destinationPort: null,
      vlans: [],
      warnings: [
        length === null
          ? `Unsupported link type ${linkType}; raw bytes retained.`
          : 'Truncated cooked capture header.',
      ],
      valid: false,
      fragmented: false,
      tcp: null,
      udp: null,
    };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type =
    linkType === 101
      ? bytes[0] >>> 4 === 6
        ? 0x86dd
        : 0x0800
      : view.getUint16(linkType === 113 ? 14 : 0);
  const ethernet = new Uint8Array(14 + bytes.length - length);
  new DataView(ethernet.buffer).setUint16(12, type);
  ethernet.set(bytes.subarray(length), 14);
  const decoded = decodeFrame(ethernet);
  delete decoded.sourceMAC;
  delete decoded.destinationMAC;
  if (decoded.transportOffset !== undefined) decoded.transportOffset += length - 14;
  if (decoded.payloadOffset !== undefined) decoded.payloadOffset += length - 14;
  return { ...decoded, linkHeaderBytes: length, cooked: linkType !== 101 };
}

function summarize(result) {
  let min = null,
    max = null,
    previous = null,
    outOfOrder = 0;
  const flows = new Map();
  for (const packet of result.packets) {
    if (packet.timestampExact) {
      const time = packet.timestampExact;
      if (previous && compareTime(time, previous) < 0) outOfOrder++;
      previous = time;
      if (!min || compareTime(time, min) < 0) min = time;
      if (!max || compareTime(time, max) > 0) max = time;
    }
    if (!packet.source || !packet.destination) continue;
    const endpoint = (address, port) => (port === null ? address : `[${address}]:${port}`);
    const endpoints = [
      endpoint(packet.source, packet.sourcePort),
      endpoint(packet.destination, packet.destinationPort),
    ].sort();
    const key = JSON.stringify([
      packet.section,
      packet.interfaceId,
      packet.vlans,
      packet.protocol,
      endpoints,
    ]);
    packet.flowKey = key;
    if (!flows.has(key))
      flows.set(key, {
        key,
        endpoints,
        protocol: packet.protocol,
        section: packet.section,
        interfaceId: packet.interfaceId,
        packets: 0,
        capturedBytes: 0,
        wireBytes: 0,
      });
    const flow = flows.get(key);
    flow.packets++;
    flow.capturedBytes += packet.capturedBytes;
    flow.wireBytes += packet.wireBytes;
  }
  for (const packet of result.packets) {
    packet.relativeMs =
      packet.timestampExact && min
        ? Number(
            BigInt(packet.timestampExact.numerator) * BigInt(min.denominator) -
              BigInt(min.numerator) * BigInt(packet.timestampExact.denominator),
          ) /
          Number(BigInt(packet.timestampExact.denominator) * BigInt(min.denominator)) /
          1e6
        : null;
  }
  result.flows = [...flows.values()].sort(
    (a, b) => b.packets - a.packets || a.key.localeCompare(b.key),
  );
  result.summary = {
    packets: result.packets.length,
    flows: result.flows.length,
    capturedBytes: result.packets.reduce((sum, packet) => sum + packet.capturedBytes, 0),
    wireBytes: result.packets.reduce((sum, packet) => sum + packet.wireBytes, 0),
    truncated: result.packets.filter((packet) => packet.truncated).length,
    invalid: result.packets.filter((packet) => !packet.valid).length,
    diagnostics: result.packets.filter((packet) => packet.warnings.length).length,
    untimed: result.packets.filter((packet) => !packet.timestampExact).length,
    outOfOrder,
    durationMs:
      min && max
        ? Number(
            BigInt(max.numerator) * BigInt(min.denominator) -
              BigInt(min.numerator) * BigInt(max.denominator),
          ) /
          Number(BigInt(max.denominator) * BigInt(min.denominator)) /
          1e6
        : 0,
  };
  return result;
}

export function parseCapture(input) {
  const bytes =
    input instanceof Uint8Array
      ? input
      : input instanceof ArrayBuffer
        ? new Uint8Array(input)
        : null;
  if (!bytes || bytes.length < 12 || bytes.length > MAX_BYTES)
    throw Error('Capture must be from 12 bytes to 8 MB.');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(0) !== 0x0a0d0d0a) {
    const legacy = parsePCAP(bytes);
    return summarize({
      ...legacy,
      container: 'PCAP',
      sections: 1,
      skippedBlocks: 0,
      notices: [],
      interfaces: [
        { section: 0, id: 0, name: 'Ethernet', linkType: 1, snaplen: legacy.format.snaplen },
      ],
      packets: legacy.packets.map((packet) => ({
        ...packet,
        section: 0,
        interfaceId: 0,
        linkType: 1,
        timestampExact: { numerator: packet.timestampNs, denominator: '1' },
      })),
    });
  }
  const result = {
    container: 'PCAPNG',
    sections: 0,
    interfaces: [],
    packets: [],
    skippedBlocks: 0,
    notices: [],
  };
  let offset = 0,
    little = true,
    section = -1,
    sectionEnd = null,
    interfaces = [],
    blocks = 0;
  while (offset < bytes.length) {
    if (++blocks > MAX_BLOCKS) throw Error('PCAPNG exceeds 50,000 blocks.');
    if (offset + 12 > bytes.length) throw Error('Truncated PCAPNG block.');
    const isSection = view.getUint32(offset) === 0x0a0d0d0a;
    if (isSection) {
      if (sectionEnd !== null && offset !== sectionEnd)
        throw Error('PCAPNG section length does not match its boundary.');
      const magic = view.getUint32(offset + 8);
      if (![0x1a2b3c4d, 0x4d3c2b1a].includes(magic))
        throw Error('Invalid PCAPNG byte-order magic.');
      little = magic === 0x4d3c2b1a;
    } else if (section < 0) throw Error('PCAPNG requires a section header first.');
    const type = view.getUint32(offset, little),
      length = view.getUint32(offset + 4, little),
      end = offset + length;
    if (
      length < 12 ||
      length % 4 !== 0 ||
      end > bytes.length ||
      view.getUint32(end - 4, little) !== length
    )
      throw Error(`Invalid PCAPNG block length/trailer at byte ${offset}.`);
    if (!isSection && sectionEnd !== null && end > sectionEnd)
      throw Error('Block extends beyond declared section length.');
    if (isSection) {
      if (
        length < 28 ||
        view.getUint16(offset + 12, little) !== 1 ||
        view.getUint16(offset + 14, little) !== 0
      )
        throw Error('Only PCAPNG section version 1.0 is supported.');
      if (++result.sections > MAX_SECTIONS) throw Error('PCAPNG exceeds 64 sections.');
      section++;
      interfaces = [];
      const declared = view.getBigInt64(offset + 16, little);
      if (declared < -1n || declared > BigInt(bytes.length - end))
        throw Error('Invalid declared PCAPNG section length.');
      sectionEnd = declared === -1n ? null : end + Number(declared);
      options(bytes, view, offset + 24, end - 4, little);
    } else if (type === 1) {
      if (length < 20 || view.getUint16(offset + 10, little) !== 0)
        throw Error('Invalid PCAPNG interface descriptor.');
      if (result.interfaces.length >= MAX_INTERFACES)
        throw Error('PCAPNG exceeds 1,024 interfaces.');
      const snaplen = view.getUint32(offset + 12, little),
        linkType = view.getUint16(offset + 8, little);
      if (snaplen > 16 * 1024 * 1024) throw Error('Interface snaplen exceeds 16 MB.');
      const opts = options(bytes, view, offset + 16, end - 4, little);
      const resolution = singleton(opts, 9, 1)?.[0] ?? 6,
        offsetBytes = singleton(opts, 14, 8),
        name = singleton(opts, 2);
      const units = resolution & 128 ? 2n ** BigInt(resolution & 127) : 10n ** BigInt(resolution);
      const timeOffset = offsetBytes
        ? new DataView(offsetBytes.buffer, offsetBytes.byteOffset, 8).getBigInt64(0, little)
        : 0n;
      const descriptor = {
        section,
        id: interfaces.length,
        linkType,
        snaplen,
        resolution,
        unitsPerSecond: String(units),
        offsetSeconds: String(timeOffset),
        name: name
          ? new TextDecoder().decode(name).slice(0, 200)
          : `Interface ${interfaces.length}`,
      };
      interfaces.push(descriptor);
      result.interfaces.push(descriptor);
    } else if (type === 6 || type === 3) {
      if (result.packets.length >= MAX_PACKETS)
        throw Error('Captures are limited to 10,000 packets.');
      if (length < (type === 6 ? 32 : 16)) throw Error('Truncated PCAPNG packet block.');
      const interfaceId = type === 6 ? view.getUint32(offset + 8, little) : 0,
        descriptor = interfaces[interfaceId];
      if (!descriptor) throw Error('Packet references an undefined interface.');
      const original = view.getUint32(offset + (type === 6 ? 24 : 8), little);
      const captured =
        type === 6
          ? view.getUint32(offset + 20, little)
          : Math.min(original, descriptor.snaplen || original);
      const dataOffset = offset + (type === 6 ? 28 : 12),
        dataEnd = dataOffset + align(captured);
      if (
        captured > original ||
        (descriptor.snaplen && captured > descriptor.snaplen) ||
        original > 16 * 1024 * 1024 ||
        dataEnd > end - 4
      )
        throw Error('Invalid PCAPNG packet lengths.');
      if (type === 3 && dataEnd !== end - 4)
        throw Error('Simple packet block has unexpected trailing bytes.');
      const opts = type === 6 ? options(bytes, view, dataEnd, end - 4, little) : [];
      let timestampNs = null,
        timestampExact = null;
      if (type === 6) {
        const ticks =
          (BigInt(view.getUint32(offset + 12, little)) << 32n) |
          BigInt(view.getUint32(offset + 16, little));
        const denominator = BigInt(descriptor.unitsPerSecond);
        const numerator = ticks * NS + BigInt(descriptor.offsetSeconds) * NS * denominator;
        timestampNs = String(floorDivide(numerator, denominator));
        timestampExact = {
          numerator: String(numerator),
          denominator: String(denominator),
          ticks: String(ticks),
        };
      }
      const flagBytes = singleton(opts, 2, 4),
        dropBytes = singleton(opts, 4, 8);
      const flags = flagBytes
        ? new DataView(flagBytes.buffer, flagBytes.byteOffset, 4).getUint32(0, little)
        : null;
      const packet = {
        id: result.packets.length + 1,
        section,
        interfaceId,
        linkType: descriptor.linkType,
        timestampNs,
        timestampExact,
        dataOffset,
        capturedBytes: captured,
        wireBytes: original,
        truncated: captured < original,
        directionHint: flags === null ? null : flags & 3,
        reportedCaptureDrops: dropBytes
          ? String(new DataView(dropBytes.buffer, dropBytes.byteOffset, 8).getBigUint64(0, little))
          : null,
        ...decodeLink(bytes.subarray(dataOffset, dataOffset + captured), descriptor.linkType),
      };
      if (timestampNs === null)
        packet.warnings.push('Simple Packet Block has no timestamp; timing inference disabled.');
      result.packets.push(packet);
    } else {
      result.skippedBlocks++;
      if (type === 2 && !result.notices.includes('Obsolete Packet Blocks are not decoded.'))
        result.notices.push('Obsolete Packet Blocks are not decoded.');
      if (type === 10 && !result.notices.includes('Decryption Secrets Blocks ignored.'))
        result.notices.push('Decryption Secrets Blocks ignored.');
    }
    offset = end;
  }
  if (sectionEnd !== null && offset !== sectionEnd)
    throw Error('Final section length is incomplete.');
  return summarize(result);
}
