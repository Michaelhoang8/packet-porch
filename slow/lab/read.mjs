// node slow/lab/read.mjs one.pcapng two.pcapng      Prints the blame for each capture as JSON lines.
import { readFileSync } from "node:fs";
import { parseCapture } from "../../container.js";
import { analyzeTCP } from "../../tcp.js";
import { diagnose, simplify } from "../diagnose.js";
for (const name of process.argv.slice(2)) {
  const raw = readFileSync(name),
    capture = parseCapture(raw),
    byId = new Map(capture.packets.map((p) => [p.id, p]));
  for (const c of analyzeTCP(capture, raw).connections) {
    const r = diagnose(simplify(c.packetIds.map((id) => byId.get(id)), raw)),
      round = (v) => Math.round(v * 10) / 10;
    console.log(JSON.stringify({ file: name.split("/").at(-1), worst: r.worst, total: round(r.total), ...Object.fromEntries(Object.entries(r.totals).map(([k, v]) => [k, round(v)])), resent: r.resent, lag: r.lag.map(round) }));
  }
}
