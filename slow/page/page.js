import { parseCapture } from "../../container.js";
import { analyzeTCP } from "../../tcp.js";
import { SUSPECTS, diagnose, simplify } from "../diagnose.js";
const $ = (id) => document.getElementById(id),
  html = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]),
  calm = matchMedia("(prefers-reduced-motion: reduce)").matches,
  WHO = {
    sender: { name: "The sender", hint: "It took too long to answer." },
    road: { name: "The road", hint: "It’s too far, or too narrow." },
    lost: { name: "The potholes", hint: "Packets went missing on the way." },
    reader: { name: "The reader", hint: "Its porch was full, so nothing more could be dropped off." },
  },
  color = (who) => `var(--${who})`,
  secs = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(2)} seconds` : `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} milliseconds`);

/* ---------- reading a capture ---------- */
function open(raw) {
  const capture = parseCapture(raw),
    byId = new Map(capture.packets.map((p) => [p.id, p]));
  return analyzeTCP(capture, raw)
    .connections.map((c) => {
      const list = simplify(c.packetIds.map((id) => byId.get(id)), raw);
      return { ...diagnose(list), ends: c.endpoints, count: list.length };
    })
    .filter((c) => c.worst && c.total > 0);
}
const cases = ["answer", "far", "lost", "reader", "mixed"].map((k) => open(Uint8Array.from(atob(SAMPLES[k]), (c) => c.charCodeAt(0)))[0]);

/* ---------- the picture ---------- */
let W = 1400,
  H = 470,
  at = {};
function art() {
  const small = innerWidth < 820;
  W = small ? 700 : 1400;
  H = small ? 560 : 470;
  const g = H - 118, // where the ground starts
    h = W - (small ? 262 : 330); // left wall of the house
  at = { from: small ? 150 : 214, to: h - 24, road: g + 46, porch: h - 6, floor: g + 2, holes: [0.36, 0.55, 0.72].map((f) => (small ? 170 : 230) + f * (h - (small ? 190 : 260))) };
  const plank = Array.from({ length: 11 }, (_, i) => `<path d="M${h + 62} ${g - 200 + i * 18}H${W + 10}" stroke="#ea7fa3" stroke-width="2.5"/>`).join("");
  $("art").innerHTML = `<svg viewBox="0 0 ${W} ${H}" aria-hidden="true">
<g fill="#fff"><ellipse cx="${W * 0.36}" cy="96" rx="70" ry="20"/><ellipse cx="${W * 0.4}" cy="80" rx="46" ry="24"/><ellipse cx="${W * 0.62}" cy="140" rx="60" ry="16"/></g>
<path d="M0 ${g - 34}Q${W * 0.25} ${g - 96} ${W * 0.5} ${g - 38}T${W} ${g - 60}V${H}H0Z" fill="#a5dc8b"/><path d="M0 ${g}H${W}V${H}H0Z" fill="#7cc566"/>
<path d="M0 ${g + 20}H${W}V${g + 78}H0Z" fill="#5a4a63"/><path d="M0 ${g + 49}H${W}" stroke="#fff" stroke-width="4" stroke-dasharray="30 24"/>
${at.holes.map((x) => `<ellipse cx="${x}" cy="${g + 51}" rx="${small ? 30 : 40}" ry="13" fill="#2b1f33"/><ellipse cx="${x}" cy="${g + 47}" rx="${small ? 25 : 34}" ry="8" fill="#140d19"/>`).join("")}
<g transform="translate(${small ? 6 : 28} ${g - 190}) scale(${small ? 0.82 : 1})"><path d="M0 ${small ? 232 : 192}V52L88 4l88 48V${small ? 232 : 192}Z" fill="#6a45d8"/><path d="M-10 58 88 0l98 58" fill="none" stroke="#3a1136" stroke-width="13" stroke-linejoin="round"/><rect x="30" y="84" width="116" height="${small ? 148 : 108}" fill="#2a1550"/><path d="M30 102h116M30 118h116" stroke="#8e70ea" stroke-width="5"/><text x="88" y="72" text-anchor="middle" font-family="Show" font-weight="700" font-size="25" fill="#fff">Sender</text></g>
<g><path d="M${h + 62} ${g + 4}V${g - 212}H${W + 10}V${g + 4}Z" fill="#ff93b6"/>${plank}<path d="M${h + 26} ${g - 206}L${h + (small ? 170 : 210)} ${g - 300}H${W + 40}V${g - 206}Z" fill="#3a1136"/>
<rect x="${h + 96}" y="${g - 132}" width="72" height="136" fill="#d81f2a" stroke="#fff" stroke-width="7"/><circle cx="${h + 154}" cy="${g - 62}" r="5.5" fill="#ffd64f"/><rect x="${h + 196}" y="${g - 128}" width="70" height="66" fill="#bfeaff" stroke="#fff" stroke-width="7"/><path d="M${h + 231} ${g - 128}v66M${h + 196} ${g - 95}h70" stroke="#fff" stroke-width="5"/>
<path d="M${h - 34} ${g + 4}H${W}V${g + 20}H${h - 34}Z" fill="#fff"/><path d="M${h - 24} ${g + 4}V${g - 176}" stroke="#fff" stroke-width="11"/><path d="M${h - 46} ${g - 174}L${h + 62} ${g - 214}V${g - 190}L${h - 46} ${g - 160}Z" fill="#fff"/>
<text x="${h + (small ? 150 : 190)}" y="${g - 160}" text-anchor="middle" font-family="Show" font-weight="700" font-size="27" fill="#3a1136">Reader</text></g></svg>`;
}

/* ---------- the replay ---------- */
let now = null,
  drops = [],
  acks = [],
  gaps = [],
  started = 0,
  raf = 0,
  scale = 8;
function load(c) {
  now = c;
  // The side that sent the most data is the sender in the picture.
  const sent = [0, 1].map((s) => c.list.filter((p) => p.side === s).reduce((t, p) => t + p.bytes, 0)),
    s = sent[1] >= sent[0] ? 1 : 0;
  c.from = s;
  const half = Math.max(c.lag[s] / 2, c.total * 0.012);
  drops = c.list.filter((p) => p.side === s && p.bytes).map((p) => ({ t: p.t, go: p.t - half, again: p.again }));
  acks = c.list.filter((p) => p.side !== s).map((p) => ({ t: p.t, end: p.t + half, ask: p.bytes > 0 }));
  // How many pieces are missing after each arrival.
  gaps = [];
  let got = [];
  for (const p of c.list) {
    if (p.side !== s || p.end <= p.seq) continue;
    let [a, b] = [p.seq, p.end];
    const next = [];
    for (const [x, y] of got) y < a || x > b ? next.push([x, y]) : ((a = Math.min(a, x)), (b = Math.max(b, y)));
    next.push([a, b]);
    got = next.sort((m, n) => m[0] - n[0]);
    gaps.push({ t: p.t, n: Math.round(got.slice(1).reduce((t, r, i) => t + r[0] - got[i][1], 0) / c.mss) });
  }
  const play = 8500;
  scale = play / c.total;
  $("slow").textContent = scale > 1.3 ? `This took ${secs(c.total)}. You’re watching it ${scale >= 10 ? Math.round(scale) : scale.toFixed(1)} times slower.` : scale < 0.77 ? `This took ${secs(c.total)}. You’re watching it ${(1 / scale).toFixed(1)} times faster.` : `This took ${secs(c.total)}.`;
  replay();
}
function replay() {
  cancelAnimationFrame(raf);
  started = performance.now();
  if (calm) return draw(now.total);
  const tick = (t) => {
    const ms = Math.min(now.total, Math.max(0, t - started) / scale);
    draw(ms);
    if (ms < now.total) raf = requestAnimationFrame(tick);
  };
  raf = requestAnimationFrame(tick);
}
const box = (g, x, y, s, again) => {
  g.fillStyle = again ? "#ff6d5a" : "#d99a55";
  g.fillRect(x - s / 2, y - s, s, s);
  g.fillStyle = again ? "#b3271a" : "#a8682a";
  g.fillRect(x - s * 0.09, y - s, s * 0.18, s);
  g.strokeStyle = "#5b3413";
  g.lineWidth = 1.5;
  g.strokeRect(x - s / 2, y - s, s, s);
};
function draw(t) {
  const c = $("move"),
    k = Math.min(2, devicePixelRatio || 1),
    w = c.clientWidth,
    h = c.clientHeight;
  if (c.width !== Math.round(w * k)) c.width = Math.round(w * k);
  if (c.height !== Math.round(h * k)) c.height = Math.round(h * k);
  const g = c.getContext("2d");
  g.setTransform((k * w) / W, 0, 0, (k * h) / H, 0, 0);
  g.clearRect(0, 0, W, H);
  $("clock").textContent = `${(t / 1000).toFixed(2)} s`;
  const small = W < 900,
    size = small ? 21 : 25;
  // Missing pieces sit in the potholes until they are sent again.
  const lost = gaps.findLast((x) => x.t <= t)?.n || 0;
  for (let i = 0; i < Math.min(lost, 12); i++) box(g, at.holes[i % 3] + (Math.floor(i / 3) - 1) * 13, at.road + 8 - (i % 2) * 5, size * 0.72, true);
  // Pieces on the road.
  drops.forEach((d, i) => {
    if (t < d.go || t >= d.t) return;
    const f = (t - d.go) / (d.t - d.go);
    box(g, at.from + f * (at.to - at.from), at.road + ((i % 3) - 1) * 13 + 8, size, d.again);
  });
  // Replies fly back as paper planes.
  for (const a of acks) {
    if (t < a.t || t >= a.end) continue;
    const f = (t - a.t) / (a.end - a.t),
      x = at.to - f * (at.to - at.from),
      y = at.floor - 92 - Math.sin(f * Math.PI) * 62;
    g.fillStyle = a.ask ? "#ffd64f" : "#fff";
    g.strokeStyle = "#3a1136";
    g.lineWidth = 2;
    g.beginPath();
    g.moveTo(x - 17, y);
    g.lineTo(x + 13, y - 11);
    g.lineTo(x + 7, y);
    g.lineTo(x + 13, y + 9);
    g.closePath();
    g.fill();
    g.stroke();
  }
  // Unread data piles up on the porch.
  const heap = now.pile[1 - now.from].findLast((x) => x.t <= t),
    boxes = heap && !heap.hole && now.totals.reader > now.total * 0.05 ? Math.min(28, Math.round(heap.unread / now.mss)) : 0,
    shown = boxes > 1 ? boxes : drops.some((d) => t >= d.t && t < d.t + 30 / scale) ? 1 : 0;
  for (let i = 0; i < shown; i++) box(g, at.porch + 12 + (i % 4) * (size - 1), at.floor + 2 - Math.floor(i / 4) * (size - 1), size, false);
  // The sender is thinking whenever nothing is moving and it has been asked.
  const part = now.parts.find((p) => t >= p.from && t < p.to);
  if (part?.who === "sender" && t - part.from > 12 / scale) {
    const x = small ? 214 : 290,
      y = at.floor - 172,
      dots = 1 + (Math.floor((t * scale) / 350) % 3);
    g.fillStyle = "#fff";
    g.strokeStyle = "#3a1136";
    g.lineWidth = 4;
    g.beginPath();
    g.roundRect(x - 62, y - 32, 124, 56, 26);
    g.fill();
    g.stroke();
    g.fillStyle = "#3a1136";
    for (let i = 0; i < dots; i++) (g.beginPath(), g.arc(x - 24 + i * 24, y - 4, 7, 0, 7), g.fill());
  }
}

/* ---------- the guess and the verdict ---------- */
let which = 0,
  judged = false;
const strip = (c) => `<div class="strip" role="img" aria-label="${SUSPECTS.map((s) => `${WHO[s].name} ${Math.round((100 * c.totals[s]) / c.total)}%`).join(", ")}">${c.parts.map((p) => `<i style="flex:${(p.to - p.from).toFixed(3)} 0 0;--c:${color(p.who)}"></i>`).join("")}</div>`;
const keys = (c) => `<ul class="keys">${SUSPECTS.filter((s) => c.totals[s] > c.total * 0.005).sort((a, b) => c.totals[b] - c.totals[a]).map((s) => `<li style="--c:${color(s)}">${WHO[s].name}, ${secs(c.totals[s])}</li>`).join("")}</ul>`;
function because(c) {
  const trip = Math.max(...c.lag),
    part = `${secs(c.totals[c.worst])} of the ${secs(c.total)}`;
  return {
    sender: `The road was clear and the porch was empty, but the sender sat there thinking. That was ${part}. A faster connection wouldn’t help. The fix is on the server.`,
    road: `Going back and forth took ${part}${trip > 0.5 ? `. One round trip is ${secs(trip)}, and a download needs a few of them` : ""}. The fix is a server that’s closer, or a wider line.`,
    lost: `${c.resent} ${c.resent === 1 ? "packet" : "packets"} had to be sent again, and waiting for them cost ${part}. Look for weak Wi-Fi, a bad cable or a crowded line.`,
    reader: `The data arrived faster than the program could take it in. The porch filled up, and the sender had to stop. That was ${part}. The fix is on the receiving computer.`,
  }[c.worst];
}
function suspects() {
  $("who").innerHTML = SUSPECTS.map((s) => `<button data-s="${s}" style="--c:${color(s)}"><b>${WHO[s].name}</b>${WHO[s].hint}</button>`).join("");
}
function judge(said) {
  judged = true;
  const c = now;
  document.querySelectorAll("#who button").forEach((b) => (b.classList.toggle("guilty", b.dataset.s === c.worst), b.classList.toggle("said", b.dataset.s === said)));
  const next = SUSPECTS.toSorted((a, b) => c.totals[b] - c.totals[a])[1],
    close = c.totals[next] > c.totals[c.worst] * 0.6;
  $("verdict").style.setProperty("--c", color(c.worst));
  $("verdict").innerHTML = `<h2>${said ? (said === c.worst ? "Got it. " : "Not this time. ") : ""}Blame ${WHO[c.worst].name.replace("The", "the")}.</h2><p>${because(c)}${close ? ` It isn’t the only one, though. ${WHO[next].name} cost ${secs(c.totals[next])} too.` : ""}</p>${strip(c)}${keys(c)}`;
  $("verdict").hidden = false;
  $("q").textContent = "Who do you blame?";
}
$("who").onclick = (e) => {
  const b = e.target.closest("button");
  if (b && !judged) judge(b.dataset.s);
};
function tabs() {
  $("cases").innerHTML = ["Case 1", "Case 2", "Case 3", "Case 4", "Messy case"].map((n, i) => `<button data-i="${i}" aria-pressed="${i === which}">${n}</button>`).join("");
}
function choose(i) {
  which = i;
  judged = false;
  $("verdict").hidden = true;
  tabs();
  suspects();
  load(cases[i]);
}
$("cases").onclick = (e) => {
  const b = e.target.closest("button");
  if (b) (choose(+b.dataset.i), $("cases").querySelector(`[data-i="${which}"]`).focus({ preventScroll: true }));
};
$("again").onclick = replay;

/* ---------- your own file ---------- */
let mine = [];
async function take(file) {
  if (!file) return;
  $("list").innerHTML = "";
  try {
    if (file.size > 8 * 1024 * 1024) throw new Error("That file is over 8 MB. Record a shorter stretch, or save only one connection from Wireshark.");
    mine = open(new Uint8Array(await file.arrayBuffer())).sort((a, b) => b.total - a.total);
    if (!mine.length) throw new Error("There’s no TCP connection carrying data in this file.");
    $("fileSay").textContent = `${mine.length} ${mine.length === 1 ? "connection" : "connections"} in ${file.name}${mine.length > 12 ? ". Here are the 12 longest" : ""}. Click one to watch it.`;
    $("list").innerHTML = mine.slice(0, 12).map((c, i) => `<li><button data-i="${i}"><span>${html(c.ends?.join(" to ") || "Connection")}<br>${secs(c.total)}, ${c.count} packets</span>${strip(c)}<span style="color:inherit"><b>${WHO[c.worst].name}</b></span></button></li>`).join("");
  } catch (error) {
    $("fileSay").textContent = /8 MB|no TCP/.test(error.message) ? error.message : `I couldn’t read that file. ${error.message}`;
  }
}
$("file").onchange = () => (take($("file").files[0]), ($("file").value = ""));
$("pick").onkeydown = (e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), $("file").click());
$("list").onclick = (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  which = -1;
  tabs();
  suspects();
  load(mine[+b.dataset.i]);
  judge(null);
  $("scene").scrollIntoView({ block: "center", behavior: calm ? "auto" : "smooth" });
};
for (const name of ["dragover", "dragleave", "drop"])
  document.addEventListener(name, (e) => {
    e.preventDefault();
    $("own").classList.toggle("over", name === "dragover");
    if (name === "drop") (take(e.dataTransfer.files[0]), $("own").scrollIntoView());
  });

art();
choose(0);
let wide = innerWidth;
addEventListener("resize", () => {
  if (innerWidth === wide) return;
  wide = innerWidth;
  art();
  replay();
});
