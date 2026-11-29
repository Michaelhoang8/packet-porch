import { compareTime } from './container.js';

const MODULUS = 4294967296;
const MAX_COMPARISONS = 2000000;
const endpoint = (packet) => `[${packet.source}]:${packet.sourcePort}`;
const endPoint = (packet) => `[${packet.destination}]:${packet.destinationPort}`;

export function unwrapSequence(value, reference) {
  return reference === null ? value : value + Math.round((reference - value) / MODULUS) * MODULUS;
}

function elapsed(sent, received) {
  if (!sent || !received || compareTime(received, sent) <= 0) return null;
  return (
    Number(
      BigInt(received.numerator) * BigInt(sent.denominator) -
        BigInt(sent.numerator) * BigInt(received.denominator),
    ) /
    Number(BigInt(received.denominator) * BigInt(sent.denominator)) /
    1e6
  );
}

export function tcpOptions(packet, raw) {
  const result = {
    windowScale: null,
    mss: null,
    timestamps: null,
    sackPermitted: false,
    warnings: [],
  };
  if (!packet.tcp || packet.transportOffset === undefined || packet.payloadOffset === undefined)
    return result;
  const start = packet.dataOffset + packet.transportOffset + 20,
    end = packet.dataOffset + packet.payloadOffset;
  let offset = start;
  while (offset < end) {
    const kind = raw[offset++];
    if (kind === 0) break;
    if (kind === 1) continue;
    if (offset >= end) {
      result.warnings.push('Truncated TCP option length.');
      break;
    }
    const length = raw[offset++];
    if (length < 2 || offset + length - 2 > end) {
      result.warnings.push('TCP option exceeds header.');
      break;
    }
    const view = new DataView(raw.buffer, raw.byteOffset + offset, length - 2);
    if (kind === 3 && length === 3) {
      result.windowScale = Math.min(14, raw[offset]);
      if (raw[offset] > 14) result.warnings.push('Window-scale value clamped to RFC maximum 14.');
    }
    if (kind === 2 && length === 4) result.mss = view.getUint16(0);
    if (kind === 4 && length === 2) result.sackPermitted = true;
    if (kind === 8 && length === 10)
      result.timestamps = { value: view.getUint32(0), echo: view.getUint32(4) };
    offset += length - 2;
  }
  return result;
}

function directionState() {
  return {
    base: null,
    high: null,
    syn: null,
    scale: null,
    finEnd: null,
    highestAck: null,
    segments: [],
    coverage: [],
    uniquePayloadBytes: 0,
    declaredPayloadBytes: 0,
    observedPayloadBytes: 0,
    duplicateBytes: 0,
    conflictBytes: 0,
    truncatedSegments: 0,
    pending: [],
  };
}

function mergeCoverage(coverage, start, end) {
  let first = 0;
  while (first < coverage.length && coverage[first][1] < start) first++;
  let last = first,
    left = start,
    right = end,
    already = 0;
  while (last < coverage.length && coverage[last][0] <= end) {
    already += Math.max(0, Math.min(end, coverage[last][1]) - Math.max(start, coverage[last][0]));
    left = Math.min(left, coverage[last][0]);
    right = Math.max(right, coverage[last][1]);
    last++;
  }
  coverage.splice(first, last - first, [left, right]);
  return end - start - already;
}

export function analyzeTCP(capture, raw) {
  const connections = [],
    current = new Map(),
    byPacket = {},
    events = [];
  let comparisons = 0,
    limited = false;
  function event(connection, packet, type, description, evidence = []) {
    const item = {
      id: `event-${events.length + 1}`,
      connectionId: connection.id,
      packetId: packet.id,
      type,
      description,
      evidencePacketIds: [...new Set([...evidence, packet.id])],
    };
    events.push(item);
    connection.events.push(item.id);
  }
  for (const packet of capture.packets) {
    if (
      !packet.valid ||
      !packet.tcp ||
      packet.sourcePort === null ||
      packet.destinationPort === null
    )
      continue;
    const endpoints = [endpoint(packet), endPoint(packet)].sort();
    const key = JSON.stringify([packet.section, packet.interfaceId, packet.vlans, endpoints]);
    const direction = endpoint(packet) === endpoints[0] ? 0 : 1,
      flags = packet.tcp.flags;
    const syn = flags.includes('SYN'),
      ack = flags.includes('ACK'),
      fin = flags.includes('FIN'),
      reset = flags.includes('RST');
    let connection = current.get(key);
    const newEpoch =
      connection &&
      syn &&
      !ack &&
      (['CLOSED', 'RESET'].includes(connection.state) ||
        (connection.directions[direction].syn &&
          connection.directions[direction].syn.sequence !== packet.tcp.sequence) ||
        connection.sawNonSyn);
    if (!connection || newEpoch) {
      connection = {
        id: `tcp-${connections.length + 1}`,
        key,
        endpoints,
        section: packet.section,
        interfaceId: packet.interfaceId,
        epoch: connection ? connection.epoch + 1 : 1,
        state: syn && !ack ? 'SYN_SEEN' : 'MIDSTREAM',
        firstPacket: packet.id,
        lastPacket: packet.id,
        packetIds: [],
        directions: [directionState(), directionState()],
        events: [],
        rttSamples: [],
        handshake: null,
        sawNonSyn: false,
        analysisLimited: false,
      };
      connections.push(connection);
      current.set(key, connection);
      if (newEpoch)
        event(
          connection,
          packet,
          'connection-epoch',
          'New observed SYN epoch for this endpoint pair; duplicated captures can be ambiguous.',
        );
    }
    connection.packetIds.push(packet.id);
    connection.lastPacket = packet.id;
    const own = connection.directions[direction],
      peer = connection.directions[1 - direction],
      options = tcpOptions(packet, raw);
    if (own.base === null) own.base = packet.tcp.sequence;
    const sequence = unwrapSequence(packet.tcp.sequence, own.high);
    const payloadStart = sequence + (syn ? 1 : 0),
      payloadEnd = payloadStart + packet.tcp.payloadBytes;
    const sequenceEnd = payloadEnd + (fin ? 1 : 0);
    const analysis = {
      connectionId: connection.id,
      direction,
      relativeSequence: sequence - own.base,
      relativeAcknowledgment: null,
      logicalSequence: sequence,
      logicalEnd: sequenceEnd,
      options,
      advertisedWindow: packet.tcp.window,
      scaledWindow: null,
      events: [],
    };
    byPacket[packet.id] = analysis;
    if (syn) {
      if (!own.syn)
        own.syn = {
          packetId: packet.id,
          sequence: packet.tcp.sequence,
          time: packet.timestampExact,
        };
      own.scale = options.windowScale;
      if (
        !['CLOSED', 'RESET'].includes(connection.state) &&
        ack &&
        !reset &&
        peer.syn &&
        packet.tcp.acknowledgment === (peer.syn.sequence + 1) % MODULUS
      ) {
        connection.handshake = {
          syn: peer.syn.packetId,
          synAck: packet.id,
          ack: null,
          synToSynAckMs: elapsed(peer.syn.time, packet.timestampExact),
          synAckSequence: packet.tcp.sequence,
          synAckWindow: packet.tcp.window,
          synAckDirection: direction,
        };
        connection.state = 'SYN_ACK_SEEN';
      }
    } else connection.sawNonSyn = true;
    if (
      ack &&
      !syn &&
      !reset &&
      !['CLOSED', 'RESET'].includes(connection.state) &&
      connection.handshake &&
      connection.handshake.ack === null &&
      direction !== connection.handshake.synAckDirection &&
      own.syn &&
      (packet.tcp.sequence - ((own.syn.sequence + 1) % MODULUS) + MODULUS) % MODULUS <
        Math.max(1, connection.handshake.synAckWindow) &&
      packet.tcp.acknowledgment === (connection.handshake.synAckSequence + 1) % MODULUS
    ) {
      connection.handshake.ack = packet.id;
      connection.state = 'ESTABLISHED';
      event(connection, packet, 'handshake', 'Observed SYN, SYN/ACK and final ACK.', [
        connection.handshake.syn,
        connection.handshake.synAck,
      ]);
    }
    if (own.syn && peer.syn && own.scale !== null && peer.scale !== null && !syn)
      analysis.scaledWindow = packet.tcp.window * 2 ** own.scale;
    if (packet.tcp.window === 0 && !syn && !reset)
      event(
        connection,
        packet,
        'zero-window',
        'Receiver advertises a zero window; this is flow control, not proof of packet loss.',
      );
    if (
      packet.truncated ||
      packet.ipTruncated ||
      packet.capturedPayloadBytes < packet.tcp.payloadBytes
    ) {
      own.truncatedSegments++;
      event(
        connection,
        packet,
        'capture-truncation',
        'Declared TCP payload is not fully captured; byte-overlap and ACK elapsed inference are disabled for this segment.',
      );
    }
    own.declaredPayloadBytes += packet.tcp.payloadBytes;
    const fullyCaptured =
      !packet.truncated &&
      !packet.ipTruncated &&
      packet.capturedPayloadBytes >= packet.tcp.payloadBytes;
    let overlaps = false;
    // Even a truncated packet can make an earlier timing attribution ambiguous:
    // the declared sequence interval is observable without the missing payload.
    for (const pending of own.pending) {
      if (Math.max(payloadStart, pending.start) < Math.min(payloadEnd, pending.end)) {
        pending.ambiguous = true;
        overlaps = true;
      }
    }
    if (packet.tcp.payloadBytes && fullyCaptured) {
      const bytes = raw.subarray(
        packet.dataOffset + packet.payloadOffset,
        packet.dataOffset + packet.payloadOffset + packet.tcp.payloadBytes,
      );
      const contributing = [],
        conflicts = new Set(),
        duplicate = new Set();
      if (!limited)
        for (const segment of own.segments) {
          if (++comparisons > MAX_COMPARISONS) {
            limited = true;
            connection.analysisLimited = true;
            break;
          }
          const start = Math.max(payloadStart, segment.start),
            end = Math.min(payloadEnd, segment.end);
          if (end <= start) continue;
          overlaps = true;
          contributing.push(segment.packetId);
          for (const pending of own.pending)
            if (pending.packetId === segment.packetId) pending.ambiguous = true;
          for (let at = start; at < end; at++) {
            if (++comparisons > MAX_COMPARISONS) {
              limited = true;
              connection.analysisLimited = true;
              break;
            }
            const oldByte = raw[segment.dataOffset + at - segment.start],
              newByte = bytes[at - payloadStart];
            (oldByte === newByte ? duplicate : conflicts).add(at);
          }
          if (limited) break;
        }
      if (limited) {
        connection.analysisLimited = true;
      } else {
        own.duplicateBytes += duplicate.size;
        if (conflicts.size) {
          own.conflictBytes += conflicts.size;
          event(
            connection,
            packet,
            'overlap-conflict',
            `${conflicts.size} observed sequence bytes differ from earlier captured content.`,
            contributing,
          );
        } else if (duplicate.size) {
          event(
            connection,
            packet,
            'overlap-identical',
            `${duplicate.size} sequence bytes repeat identical captured content; retransmission and duplicate observation are not distinguished.`,
            contributing,
          );
        }
      }
      if (own.high !== null && payloadStart > own.high)
        event(
          connection,
          packet,
          'sequence-gap',
          `${payloadStart - own.high} sequence bytes are unobserved before this segment; capture loss and reordering are possible.`,
          own.segments.length ? [own.segments.at(-1).packetId] : [],
        );
      const added = mergeCoverage(own.coverage, payloadStart, payloadEnd);
      if (own.high !== null && payloadStart < own.high && added > 0)
        event(
          connection,
          packet,
          'earlier-sequence',
          'Previously unobserved bytes arrive below the highest observed sequence; this may fill a capture-order gap.',
        );
      own.uniquePayloadBytes += added;
      own.observedPayloadBytes += packet.tcp.payloadBytes;
      own.segments.push({
        start: payloadStart,
        end: payloadEnd,
        packetId: packet.id,
        dataOffset: packet.dataOffset + packet.payloadOffset,
      });
    }
    if (packet.tcp.payloadBytes || syn || fin)
      own.pending.push({
        packetId: packet.id,
        start: payloadStart,
        end: sequenceEnd,
        time: packet.timestampExact,
        ambiguous: overlaps || limited || !fullyCaptured,
        data: packet.tcp.payloadBytes > 0,
      });
    own.high = own.high === null ? sequenceEnd : Math.max(own.high, sequenceEnd);
    if (ack && peer.base !== null) {
      const acknowledgment = unwrapSequence(packet.tcp.acknowledgment, peer.high);
      analysis.relativeAcknowledgment = acknowledgment - peer.base;
      peer.highestAck =
        peer.highestAck === null ? acknowledgment : Math.max(peer.highestAck, acknowledgment);
      const matches = peer.pending.filter((pending) => pending.end === acknowledgment);
      if (matches.length === 1 && !matches[0].ambiguous && matches[0].data && !limited) {
        const delta = elapsed(matches[0].time, packet.timestampExact);
        if (delta !== null)
          connection.rttSamples.push({
            sentPacketId: matches[0].packetId,
            ackPacketId: packet.id,
            milliseconds: delta,
            meaning:
              'Positive capture-to-ACK elapsed for an exact unambiguous observed segment end; not pure network RTT.',
          });
      }
      peer.pending = peer.pending.filter((pending) => pending.end > acknowledgment);
    }
    if (fin) {
      own.finEnd = sequenceEnd;
      if (connection.state !== 'RESET') connection.state = 'CLOSING';
    }
    if (reset) {
      connection.state = 'RESET';
      event(connection, packet, 'reset', 'Observed TCP RST flag.');
    }
    if (
      connection.state !== 'RESET' &&
      connection.directions.every(
        (state) =>
          state.finEnd !== null && state.highestAck !== null && state.highestAck >= state.finEnd,
      )
    )
      connection.state = 'CLOSED';
    analysis.events = events.filter((item) => item.packetId === packet.id).map((item) => item.id);
  }
  for (const connection of connections)
    for (const state of connection.directions) {
      state.observedGaps = state.coverage
        .slice(1)
        .map((range, index) => ({ start: state.coverage[index][1], end: range[0] }));
      delete state.pending;
    }
  return {
    connections,
    events,
    byPacket,
    comparisons,
    comparisonLimit: MAX_COMPARISONS,
    analysisLimited: limited,
    caveats: [
      'Observed capture order is not proof of source-event causality.',
      'Overlap is not a definitive retransmission classification.',
      'ACK elapsed excludes ambiguous overlapping segments and nonpositive clocks; delayed ACK and capture-vantage effects remain.',
      'Connection epochs use observed SYNs and may be ambiguous for duplicated or partial captures.',
    ],
  };
}

export function reassembleObserved(connection, direction, raw) {
  if (![0, 1].includes(direction)) throw Error('Direction must be 0 or 1.');
  const state = connection.directions[direction];
  if (connection.analysisLimited || state.conflictBytes || state.truncatedSegments)
    throw Error(
      'Cannot export a reliable observed stream with conflicts, truncation or incomplete analysis.',
    );
  if (state.coverage.length !== 1)
    throw Error('Observed stream is empty or contains capture gaps.');
  const [start, end] = state.coverage[0];
  if (end - start > 8 * 1024 * 1024) throw Error('Observed stream exceeds 8 MB.');
  const bytes = new Uint8Array(end - start);
  for (const segment of state.segments)
    bytes.set(
      raw.subarray(segment.dataOffset, segment.dataOffset + segment.end - segment.start),
      segment.start - start,
    );
  return {
    bytes,
    start,
    end,
    scope:
      'Contiguous observed payload bytes only; no claim that uncaptured connection data is complete.',
  };
}
