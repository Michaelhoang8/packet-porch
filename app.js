import { packetsCSV, MAX_BYTES } from './core.js';
import { demoCapture } from './demo.js';
const $ = (id) => document.getElementById(id);
let capture = null,
  raw = null,
  worker = null,
  revision = 0,
  page = 0,
  flowFilter = null,
  selected = 1;
function el(tag, text) {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  return n;
}
function status(text) {
  $('status').textContent = text;
}
function filtered() {
  const protocol = $('protocol').value,
    query = $('filter').value.trim().toLowerCase(),
    warnings = $('warnings').checked;
  return capture.packets.filter(
    (p) =>
      (protocol === 'all' || p.protocol === protocol) &&
      (!flowFilter || p.flowKey === flowFilter) &&
      (!warnings || p.warnings.length || p.truncated || p.repeatedRange) &&
      (!query ||
        [p.source, p.destination, p.sourcePort, p.destinationPort, p.protocol]
          .join(' ')
          .toLowerCase()
          .includes(query)),
  );
}
function endpoint(ip, port) {
  return ip ? (port === null ? ip : `[${ip}]:${port}`) : '—';
}
function inspect(id) {
  selected = id;
  for (const row of $('packets').children)
    row.classList.toggle('selected', Number(row.dataset.packet) === id);
  const p = capture.packets.find((p) => p.id === id);
  if (!p) {
    $('fields').replaceChildren();
    $('hex').textContent = 'No packets in this capture.';
    $('diagnostics').textContent = '';
    return;
  }
  $('packet-title').textContent = `Packet ${p.id} / ${p.protocol}`;
  const entries = [
    ['Timestamp / ns', p.timestampNs],
    ['Source', endpoint(p.source, p.sourcePort)],
    ['Destination', endpoint(p.destination, p.destinationPort)],
    ['Capture / wire', `${p.capturedBytes} / ${p.wireBytes} bytes`],
    ['Ethernet', `${p.sourceMAC || '—'} → ${p.destinationMAC || '—'}`],
    ['VLAN IDs', p.vlans.join(', ') || 'none'],
    ['TTL / hop limit', p.ttl ?? '—'],
  ];
  if (p.tcp)
    entries.push(
      ['TCP flags', p.tcp.flags.join(' ') || 'none'],
      ['Sequence / ACK', `${p.tcp.sequence} / ${p.tcp.acknowledgment}`],
      ['TCP payload', `${p.tcp.payloadBytes} declared bytes`],
    );
  if (p.udp) entries.push(['UDP payload', `${p.udp.payloadBytes} declared bytes`]);
  if (p.icmp) entries.push(['ICMP type / code', `${p.icmp.type} / ${p.icmp.code}`]);
  $('fields').replaceChildren(
    ...entries.map(([key, value]) => {
      const row = el('div');
      row.append(el('dt', key), el('dd', value));
      return row;
    }),
  );
  const bytes = raw.subarray(p.dataOffset, p.dataOffset + Math.min(128, p.capturedBytes)),
    lines = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const part = bytes.slice(offset, offset + 16),
      hex = [...part]
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' ')
        .padEnd(47),
      ascii = [...part].map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
    lines.push(`${offset.toString(16).padStart(4, '0')}  ${hex}  ${ascii}`);
  }
  $('hex').textContent = lines.join('\n') || '(no captured bytes)';
  const notes = [...p.warnings];
  if (p.truncated) notes.push('Capture record is shorter than the reported wire length.');
  if (p.repeatedRange)
    notes.push(
      'This direction repeated an earlier TCP sequence/length range; retransmission is not established.',
    );
  $('diagnostics').textContent =
    notes.join(' ') ||
    'No diagnostics from the supported decoders. Transport checksums are not validated.';
}
function packets() {
  if (!capture) return;
  const matches = filtered();
  page = Math.min(page, Math.max(0, Math.ceil(matches.length / 50) - 1));
  $('packets').replaceChildren(
    ...matches.slice(page * 50, page * 50 + 50).map((p) => {
      const row = el('tr'),
        notes = [
          p.tcp?.flags.join(' '),
          p.truncated ? 'truncated' : '',
          p.repeatedRange ? 'repeat range' : '',
          p.warnings.length ? `${p.warnings.length} diagnostic(s)` : '',
        ]
          .filter(Boolean)
          .join(' · ');
      row.addEventListener('click', (event) => {
        if (!event.target.closest('button')) inspect(p.id);
      });
      row.dataset.packet = p.id;
      row.dataset.protocol = p.protocol;
      row.classList.toggle('selected', p.id === selected);
      for (const value of [
        p.id,
        p.relativeMs.toFixed(3),
        p.protocol,
        endpoint(p.source, p.sourcePort),
        endpoint(p.destination, p.destinationPort),
        `${p.capturedBytes} : ${p.wireBytes}`,
        notes,
      ])
        row.append(el('td', value));
      const cell = el('td'),
        button = el('button', 'Inspect');
      button.setAttribute('aria-label', `Inspect packet ${p.id}`);
      button.addEventListener('click', () => inspect(p.id));
      cell.append(button);
      row.append(cell);
      return row;
    }),
  );
  $('page-info').textContent =
    `${matches.length} matching packets · page ${page + 1} of ${Math.max(1, Math.ceil(matches.length / 50))} · 50 per page`;
  $('previous').disabled = page === 0;
  $('next').disabled = (page + 1) * 50 >= matches.length;
  $('flow-filter').textContent = flowFilter
    ? 'Conversation filter active. Clear filters to return to the full capture.'
    : 'No conversation filter. Relative times are measured from the earliest timestamp.';
}
function svg(tag, attrs, text) {
  const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (text !== undefined) n.textContent = text;
  return n;
}
function timeline() {
  const bins = Array(60).fill(0),
    duration = Number(capture.summary.durationNs) / 1e6;
  for (const p of capture.packets)
    bins[Math.min(59, Math.floor((duration ? p.relativeMs / duration : 0) * 60))] += p.wireBytes;
  const max = Math.max(1, ...bins),
    fragment = document.createDocumentFragment();
  bins.forEach((value, i) => {
    const height = (value / max) * 72;
    const bar = svg('rect', {
      x: 15 + i * 16,
      y: 85 - height,
      width: 12,
      height,
      rx: 2,
      fill: '#8d9ac6',
    });
    bar.append(svg('title', {}, `${value} wire bytes`));
    fragment.append(bar);
  });
  fragment.append(
    svg('text', { x: 15, y: 103 }, '0 ms'),
    svg('text', { x: 980, y: 103, 'text-anchor': 'end' }, `${duration.toFixed(3)} ms`),
  );
  $('timeline').replaceChildren(fragment);
}
function render(name, milliseconds) {
  $('capture-name').textContent = name;
  $('format').textContent =
    `PCAP 2.4 · ${capture.format.endian}-endian · ${capture.format.precision} · Ethernet · snaplen ${capture.format.snaplen}`;
  const s = capture.summary;
  $('stats').replaceChildren(
    ...[
      [s.packets, 'packets'],
      [s.flows, 'conversations'],
      [s.capturedBytes.toLocaleString(), 'captured bytes'],
      [s.truncated, 'truncated records'],
      [s.repeatedRanges, 'repeated TCP ranges'],
    ].map(([value, label]) => {
      const item = el('div');
      item.append(el('strong', value), el('span', label));
      return item;
    }),
  );
  $('protocol').replaceChildren(el('option', 'All protocols'));
  $('protocol').firstElementChild.value = 'all';
  for (const protocol of [...new Set(capture.packets.map((p) => p.protocol))].sort()) {
    const option = el('option', protocol);
    option.value = protocol;
    $('protocol').append(option);
  }
  $('filter').value = '';
  $('warnings').checked = false;
  page = 0;
  flowFilter = null;
  timeline();
  packets();
  inspect(capture.packets[0]?.id ?? 0);
  $('flows').replaceChildren(
    ...capture.flows.slice(0, 100).map((flow) => {
      const row = el('tr');
      for (const value of [
        flow.protocol,
        flow.endpoints.join(' ↔ '),
        flow.packets,
        flow.wireBytes,
        flow.repeatedRanges,
      ])
        row.append(el('td', value));
      const cell = el('td'),
        button = el('button', 'Filter');
      button.setAttribute(
        'aria-label',
        `Filter ${flow.protocol} conversation ${flow.endpoints.join(' and ')}`,
      );
      button.addEventListener('click', () => {
        $('details-panel').close();
        flowFilter = flow.key;
        $('protocol').value = 'all';
        $('filter').value = '';
        $('warnings').checked = false;
        page = 0;
        packets();
      });
      cell.append(button);
      row.append(cell);
      return row;
    }),
  );
  $('flow-count').textContent =
    `Showing ${Math.min(capture.flows.length, 100)} of ${capture.flows.length} conversations. JSON includes all.`;
  $('workspace').hidden = false;
  $('details-open').disabled = false;
  status(
    `Parsed in ${milliseconds.toFixed(1)} ms · ${s.diagnostics} packets with decoder diagnostics · ${s.outOfOrder} backward timestamp transitions.`,
  );
}
function load(bytes, name) {
  worker?.terminate();
  const ticket = ++revision,
    current = new Worker('./worker.js', { type: 'module' });
  worker = current;
  $('cancel').disabled = false;
  status('Reading capture records and decoding headers…');
  current.onmessage = ({ data }) => {
    if (ticket !== revision) return;
    current.terminate();
    worker = null;
    $('cancel').disabled = true;
    if (data.error) {
      status(`Capture rejected: ${data.error}`);
      return;
    }
    raw = bytes;
    capture = data.result;
    render(name, data.milliseconds);
  };
  current.onerror = () => {
    if (ticket !== revision) return;
    current.terminate();
    worker = null;
    $('cancel').disabled = true;
    status('Capture worker failed. Try loading the file again.');
  };
  current.postMessage(bytes);
}
for (const id of ['protocol', 'filter', 'warnings'])
  $(id).addEventListener(id === 'filter' ? 'input' : 'change', () => {
    page = 0;
    packets();
  });
$('clear').addEventListener('click', () => {
  $('protocol').value = 'all';
  $('filter').value = '';
  $('warnings').checked = false;
  flowFilter = null;
  page = 0;
  packets();
});
$('previous').addEventListener('click', () => {
  page--;
  packets();
});
$('next').addEventListener('click', () => {
  page++;
  packets();
});
$('demo').addEventListener('click', () => load(demoCapture(), 'Synthetic network study.pcap'));
$('cancel').addEventListener('click', () => {
  revision++;
  worker?.terminate();
  worker = null;
  $('cancel').disabled = true;
  status('Parse cancelled; the previous capture remains available.');
});
function download(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type })),
    a = el('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$('sample').addEventListener('click', () =>
  download('packet-porch-sample.pcap', demoCapture(), 'application/vnd.tcpdump.pcap'),
);
$('csv').addEventListener('click', () =>
  download('packet-filter.csv', packetsCSV(filtered()), 'text/csv;charset=utf-8'),
);
$('report').addEventListener('click', () =>
  download('packet-analysis.json', JSON.stringify(capture, null, 2), 'application/json'),
);
$('file').addEventListener('change', async () => {
  const file = $('file').files[0];
  if (!file) return;
  worker?.terminate();
  worker = null;
  $('cancel').disabled = true;
  const ticket = ++revision;
  try {
    if (file.size > MAX_BYTES) throw Error('Captures are limited to 8 MB.');
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (ticket === revision) load(bytes, file.name);
  } catch (e) {
    if (ticket === revision) status(`Capture not loaded: ${e.message}`);
  } finally {
    $('file').value = '';
  }
});
load(demoCapture(), 'Synthetic network study.pcap');

$('details-open').onclick = () => $('details-panel').showModal();
$('details-close').onclick = () => $('details-panel').close();
