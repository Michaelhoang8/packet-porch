// Whose fault is a slow connection? Every moment between two packets gets blamed on one of four suspects.
//
//   sender  it had the question, the road was clear, and it still hadn't answered
//   road    the answer was on its way: distance, or a narrow line
//   lost    a packet went missing and everyone waited for it to be sent again
//   reader  the reader's buffer was full, so the sender had to stop
//
// It starts at the last piece of the answer and walks backwards, always asking "what was this waiting for?". A piece
// waits for the acknowledgement that let the sender send it, which waits for the piece before, and so on to the start.
// Time that isn't on that chain didn't hold anything up, so nobody gets blamed for it.
import { tcpOptions, unwrapSequence } from "../tcp.js";

export const SUSPECTS = ["sender", "road", "lost", "reader"];

/** The packets of one connection as plain numbers. Side 0 opened the connection. */
export function simplify(packets, raw) {
  const first = packets.find((p) => p.tcp.flags.includes("SYN") && !p.tcp.flags.includes("ACK")) || packets[0],
    opener = `${first.source}:${first.sourcePort}`,
    high = [null, null],
    scale = [null, null];
  let start = null;
  return packets
    .filter((p) => p.tcp && p.timestampNs)
    .map((p) => {
      const side = `${p.source}:${p.sourcePort}` === opener ? 0 : 1,
        syn = p.tcp.flags.includes("SYN"),
        ns = BigInt(p.timestampNs);
      start ??= ns;
      if (syn) scale[side] = tcpOptions(p, raw).windowScale;
      const seq = unwrapSequence(p.tcp.sequence, high[side]),
        end = seq + p.tcp.payloadBytes + (syn ? 1 : 0) + (p.tcp.flags.includes("FIN") ? 1 : 0);
      high[side] = Math.max(high[side] ?? end, end);
      const ack = p.tcp.flags.includes("ACK") ? unwrapSequence(p.tcp.acknowledgment, high[1 - side]) : null;
      const stamp = tcpOptions(p, raw).timestamps;
      return { id: p.id, stamp: stamp?.value ?? null, echo: stamp?.echo || null, t: Number(ns - start) / 1e6, side, seq, end, bytes: p.tcp.payloadBytes, syn, fin: p.tcp.flags.includes("FIN"), rst: p.tcp.flags.includes("RST"), ack, window: syn ? p.tcp.window : p.tcp.window * 2 ** (scale[0] !== null && scale[1] !== null ? scale[side] : 0) };
    });
}

/** Mark pieces that were sent again, and pieces that arrived while an earlier one was missing. */
function mark(list) {
  const got = [[], []],
    high = [null, null];
  for (const p of list) {
    p.again = p.hole = false;
    if (p.end <= p.seq) continue;
    const s = p.side;
    p.again = p.bytes > 0 && high[s] !== null && p.seq < high[s];
    let [a, b] = [p.seq, p.end];
    const next = [];
    for (const [x, y] of got[s]) y < a || x > b ? next.push([x, y]) : ((a = Math.min(a, x)), (b = Math.max(b, y)));
    next.push([a, b]);
    got[s] = next.sort((m, n) => m[0] - n[0]);
    p.hole = next.length > 1;
    high[s] = Math.max(high[s] ?? p.end, p.end);
  }
}

export function diagnose(packets) {
  const totals = { sender: 0, road: 0, lost: 0, reader: 0 },
    last = packets.findLastIndex((p) => p.bytes > 0),
    list = packets.slice(0, last + 1).map((p, i) => ({ ...p, i }));
  if (last < 1) return { totals, parts: [], total: 0, worst: null, resent: 0, lag: [0, 0], list, pile: [[], []], mss: 1460 };
  mark(list);
  // How long this capture waits for each side to react, taken from the opening handshake.
  const syn = list.find((p) => p.syn && p.side === 0),
    synAck = list.find((p) => p.syn && p.side === 1),
    third = synAck && list.find((p) => p.side === 0 && !p.syn && p.i > synAck.i),
    lag = [synAck && third ? third.t - synAck.t : 0, syn && synAck ? synAck.t - syn.t : 0],
    talk = [0, 1].map((s) => list.filter((p) => p.side === s)),
    data = talk.map((l) => l.filter((p) => p.bytes > 0)),
    mss = Math.max(536, ...list.map((p) => Math.min(p.bytes, 1460))),
    parts = [];
  // Some replies come back a little sooner than the first one did.
  const early = (side) => Math.max(0, lag[side] * 0.9 - 1);
  data.forEach((l) => l.forEach((p, k) => (p.k = k)));
  const blame = (who, from, to) => {
    if (to - from < 1e-6) return;
    const next = parts.at(-1);
    next && next.who === who ? (next.from = from) : parts.push({ who, from, to });
  };
  /** The last thing this side had heard when it sent p: its timestamp echo says so exactly, else go by the delay. */
  const heard = (p) => {
    const words = talk[1 - p.side];
    let best = null;
    for (const q of words) {
      if (q.i >= p.i || q.t > p.t - early(p.side)) break;
      if (p.echo !== null && q.stamp !== null && ((q.stamp - p.echo) | 0) > 0) break;
      best = q;
    }
    return best;
  };
  /** The usual time between pieces near p, which shows how wide the road is. */
  const usual = (p) => {
    const near = data[p.side].slice(Math.max(0, p.k - 12), p.k + 13),
      gaps = near.slice(1).map((q, i) => q.t - near[i].t).sort((a, b) => a - b);
    return gaps.length > 5 ? gaps[gaps.length >> 1] : 0;
  };
  // How much each side had received but not read yet. The room it offers shrinks as unread data piles up. While a
  // packet is missing the pile is not the reader's doing, because it can't read past the gap.
  const pile = [0, 1].map((side) => {
    const steps = [];
    let most = 0,
      room = 0,
      ack = null,
      edge = null,
      hole = false;
    for (const p of list) {
      if (p.side !== side && p.bytes) hole = p.hole;
      if (p.side === side && p.ack !== null && !p.syn) {
        room = p.window;
        ack = p.ack;
        most = Math.max(most, room);
        steps.push({ t: p.t, unread: most - room, most, hole });
      } else if (p.side !== side && p.bytes && ack !== null) {
        edge = Math.max(edge ?? p.end, p.end);
        steps.push({ t: p.t, unread: most - room + Math.max(0, edge - ack), most, hole });
      }
    }
    return steps;
  });
  /** Blame the time from a to b on the reader while unread data was piled up, and on the road otherwise. */
  const share = (reader, a, b) => {
    const steps = pile[reader];
    let k = steps.findLastIndex((x) => x.t <= b);
    for (let to = b; to > a; k--) {
      const step = steps[k],
        from = step ? Math.max(a, step.t) : a;
      blame(step && !step.hole && step.unread > Math.max(2 * mss, step.most * 0.12) ? "reader" : "road", from, to);
      to = from;
      if (!step) break;
    }
  };
  let p = list[last];
  while (p.t > 0) {
    if (synAck && p.i <= (third?.i ?? synAck.i) + 0) {
      blame("road", 0, p.t);
      break;
    }
    const before = p.bytes ? data[p.side][p.k - 1] : null,
      cue = heard(p);
    if (!cue) {
      const from = before ? before.t : 0;
      blame("road", from, p.t);
      if (!before) break;
      p = before;
      continue;
    }
    if (!p.bytes) {
      // An acknowledgement. What did it answer, and how long did the reader sit on it?
      const seen = data[1 - p.side].filter((d) => d.i < p.i && d.t <= p.t - early(p.side)),
        latest = seen.at(-1),
        // A prompt reply answers whatever just came in, even when a gap stops its number from going up.
        answered = latest && p.t - lag[p.side] - latest.t < 1.5 ? latest : seen.findLast((d) => d.end <= p.ack);
      if (!answered || answered.t >= p.t) {
        blame("road", cue.t, p.t);
        p = cue;
        continue;
      }
      const ready = Math.min(p.t, answered.t + lag[p.side]);
      blame(p.t - ready > 1.5 ? "reader" : "road", ready, p.t);
      blame("road", answered.t, ready);
      p = answered;
      continue;
    }
    const ready = Math.min(p.t, cue.t + lag[p.side]),
      follows = before && before.t > ready,
      start = follows ? before.t : ready,
      wait = p.t - start,
      full = p.seq >= cue.ack + cue.window - mss || (before && before.end >= cue.ack + cue.window - mss),
      long = wait > Math.max(3, usual(p) * 3, lag[p.side] * 0.2);
    // A repeat with no gap before it is only the sender knocking on a full reader's door.
    // When the end of a batch goes missing, nothing shows the gap: the sender just goes quiet until its timer runs out,
    // a fifth of a second or so plus a trip, then repeats one full piece. A sender that was only busy sends a whole batch.
    const after = data[p.side][p.k + 1],
      timer = wait > 195 && wait < (lag[p.side] + 230) * 1.3,
      alone = timer && before?.bytes >= mss * 0.9 && (after ? p.bytes >= mss * 0.9 && after.t - p.t > lag[p.side] * 0.7 : true),
      lost = (p.again && (before?.hole || !full)) || (long && before?.hole) || (alone && !full);
    if (lost || long) blame(lost ? "lost" : full ? "reader" : "sender", start, p.t);
    else share(1 - p.side, start, p.t);
    if (follows) p = before;
    else {
      if (lost) blame("lost", cue.t, ready);
      else share(1 - p.side, cue.t, ready);
      p = cue;
    }
  }
  parts.reverse();
  for (const x of parts) totals[x.who] += x.to - x.from;
  return { totals, parts, total: list[last].t, worst: SUSPECTS.toSorted((a, b) => totals[b] - totals[a])[0], resent: list.filter((x) => x.again).length, lag, list, pile, mss };
}
