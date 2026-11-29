import { MAX_BYTES, packetsCSV } from './core.js';
import { reassembleObserved } from './tcp.js';
import { demoCapture } from './demo.js';

const $ = (id) => document.getElementById(id),
  PAGE = 14;
let capture = null,
  analysis = null,
  raw = null,
  worker = null,
  revision = 0,
  selectedConnection = null;
let selectedPacket = null,
  page = 0,
  bytePage = 0,
  region = 'frame',
  activeView = 'sequence',
  source = null,
  stream = null;
const shortEndpoint = (value) => value.replaceAll('[', '').replaceAll(']', '');
const size = (value) => (value >= 1024 ? `${(value / 1024).toFixed(1)} KiB` : `${value} B`);
const labels = {
  handshake: 'Handshake',
  'zero-window': 'Zero window',
  reset: 'Reset',
  'overlap-identical': 'Repeated bytes',
  'overlap-conflict': 'Conflicting bytes',
  'sequence-gap': 'Sequence gap',
  'earlier-sequence': 'Earlier sequence',
  'capture-truncation': 'Truncated data',
  'connection-epoch': 'New SYN epoch',
};

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function svg(tag, attributes = {}, text) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  if (text !== undefined) node.textContent = text;
  return node;
}
function connection() {
  return analysis?.connections.find((item) => item.id === selectedConnection) || null;
}
function filteredPackets() {
  if (!capture) return [];
  const current = connection(),
    ids = current ? new Set(current.packetIds) : null,
    filter = $('packet-filter').value;
  return capture.packets.filter(
    (packet) =>
      (!ids || ids.has(packet.id)) &&
      (filter === 'all' ||
        (filter === 'data' && packet.tcp?.payloadBytes > 0) ||
        (filter === 'evidence' &&
          (analysis.byPacket[packet.id]?.events.length || packet.warnings.length))),
  );
}
function activate(node, callback) {
  node.addEventListener('click', callback);
  node.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      callback();
    }
  });
}

function rail() {
  const query = $('search').value.toLowerCase().trim();
  $('connection-list').replaceChildren(
    ...analysis.connections
      .filter((item) => item.endpoints.join(' ').toLowerCase().includes(query))
      .map((item) => {
        const button = element('button', undefined, 'connection');
        button.setAttribute('aria-pressed', String(item.id === selectedConnection));
        const heading = element('span', undefined, 'connection-name');
        heading.append(
          element('span', `TCP ${item.id.slice(4)}`),
          element('span', item.state.replaceAll('_', ' '), 'connection-state-mini'),
        );
        button.append(
          heading,
          ...item.endpoints.map((value) =>
            element('span', shortEndpoint(value), 'connection-endpoint'),
          ),
          element(
            'span',
            `${item.packetIds.length} packets · epoch ${item.epoch}`,
            'connection-packets',
          ),
        );
        button.onclick = () => selectConnection(item.id);
        return button;
      }),
  );
  $('all-packets').setAttribute('aria-pressed', String(!selectedConnection));
  $('connection-count').textContent = analysis.connections.length;
  $('total-packets').textContent = capture.packets.length.toLocaleString();
}

function selectConnection(id) {
  selectedConnection = id;
  page = 0;
  selectedPacket = null;
  bytePage = 0;
  if (!id) activeView = 'packets';
  else if (activeView === 'stream') activeView = 'sequence';
  rail();
  render();
}

function ruler() {
  const duration = capture.summary.durationMs;
  $('time-labels').replaceChildren(
    ...[0, duration / 2, duration].map((value) => element('span', `${value.toFixed(1)} ms`)),
  );
  const chart = $('time-ruler');
  chart.replaceChildren();
  const current = connection(),
    allowed = current ? new Set(current.packetIds) : null;
  for (const packet of capture.packets) {
    if (packet.relativeMs === null || (allowed && !allowed.has(packet.id))) continue;
    const x = duration ? (packet.relativeMs / duration) * 896 + 2 : 2;
    chart.append(
      svg('line', {
        x1: x,
        x2: x,
        y1: 12,
        y2: 28,
        stroke: packet.id === selectedPacket ? '#f3ba7b' : '#426b83',
        'stroke-width': packet.id === selectedPacket ? 3 : 1,
      }),
    );
  }
  for (const item of analysis.events.filter(
    (item) => !current || item.connectionId === current.id,
  )) {
    const packet = capture.packets[item.packetId - 1];
    if (packet.relativeMs === null) continue;
    const marker = svg('circle', {
      cx: duration ? (packet.relativeMs / duration) * 896 + 2 : 2,
      cy: 8,
      r: 4,
      fill: '#eeb06e',
      role: 'button',
      tabindex: 0,
      'aria-label': `${labels[item.type]} packet ${packet.id}`,
    });
    activate(marker, () => inspect(packet.id, true));
    chart.append(marker);
  }
}

function renderLadder(rows) {
  const diagram = $('ladder'),
    height = Math.max(320, rows.length * 30 + 22);
  diagram.setAttribute('viewBox', `0 0 900 ${height}`);
  diagram.replaceChildren();
  for (const x of [230, 680])
    diagram.append(
      svg('line', {
        x1: x,
        x2: x,
        y1: 0,
        y2: height,
        stroke: '#375568',
        'stroke-dasharray': '3 5',
      }),
    );
  const current = connection();
  $('lane-a').textContent = current ? shortEndpoint(current.endpoints[0]) : 'Source';
  $('lane-b').textContent = current ? shortEndpoint(current.endpoints[1]) : 'Destination';
  rows.forEach((packet, index) => {
    const y = index * 30 + 20,
      decoded = analysis.byPacket[packet.id],
      forward = (decoded?.direction ?? 0) === 0;
    const from = forward ? 230 : 680,
      to = forward ? 680 : 230;
    const group = svg('g', {
      class: 'ladder-row',
      role: 'button',
      tabindex: 0,
      'aria-label': `Inspect packet ${packet.id} ${(packet.tcp?.flags || []).join(' ')}`,
      'aria-selected': String(packet.id === selectedPacket),
    });
    group.append(
      svg('rect', {
        x: 0,
        y: y - 17,
        width: 900,
        height: 30,
        fill: 'transparent',
        class: 'row-background',
      }),
    );
    group.append(
      svg('text', { x: 9, y: y + 3, fill: '#607f94' }, String(packet.id).padStart(4, '0')),
    );
    group.append(
      svg(
        'text',
        { x: 75, y: y + 3, fill: '#8faebe' },
        packet.relativeMs === null ? 'untimed' : `${packet.relativeMs.toFixed(3)}`,
      ),
    );
    const special = decoded?.events.length,
      color = special ? '#edb77f' : packet.tcp?.payloadBytes ? '#87d3d5' : '#547b91';
    group.append(
      svg('line', {
        x1: from,
        x2: to,
        y1: y,
        y2: y,
        stroke: color,
        'stroke-width': packet.tcp?.payloadBytes ? 1.8 : 1,
      }),
    );
    const arrow = forward
      ? `${to},${y} ${to - 7},${y - 4} ${to - 7},${y + 4}`
      : `${to},${y} ${to + 7},${y - 4} ${to + 7},${y + 4}`;
    group.append(svg('polygon', { points: arrow, fill: color }));
    const caption = `${(packet.tcp?.flags || []).join(', ')}${packet.tcp?.payloadBytes ? `   ${packet.tcp.payloadBytes} B` : ''}`;
    group.append(
      svg('rect', {
        x: 365,
        y: y - 10,
        width: 180,
        height: 17,
        fill: packet.id === selectedPacket ? '#263c4b' : '#111a23',
      }),
    );
    group.append(svg('text', { x: 455, y: y + 3, fill: color, 'text-anchor': 'middle' }, caption));
    group.append(
      svg(
        'text',
        { x: 720, y: y + 3, fill: '#698b9f' },
        decoded ? `seq ${decoded.relativeSequence}` : packet.protocol,
      ),
    );
    activate(group, () => inspect(packet.id));
    diagram.append(group);
  });
}

function renderTable(rows) {
  $('packet-rows').replaceChildren(
    ...rows.map((packet) => {
      const row = element('tr');
      row.tabIndex = 0;
      row.setAttribute('role', 'button');
      row.setAttribute('aria-label', `Inspect packet ${packet.id}`);
      row.classList.toggle('selected', packet.id === selectedPacket);
      for (const value of [
        packet.id,
        packet.relativeMs === null ? 'untimed' : packet.relativeMs.toFixed(3),
        packet.source
          ? `${packet.source}${packet.sourcePort === null ? '' : ':' + packet.sourcePort}`
          : '—',
        packet.destination
          ? `${packet.destination}${packet.destinationPort === null ? '' : ':' + packet.destinationPort}`
          : '—',
        packet.protocol,
        packet.capturedBytes,
        packet.tcp?.flags.join(', ') || '',
      ])
        row.append(element('td', value));
      activate(row, () => inspect(packet.id));
      return row;
    }),
  );
}

function renderEvidence() {
  const current = connection(),
    events = analysis.events.filter((item) => !current || item.connectionId === current.id);
  $('event-count').textContent = events.length;
  const shown = events.slice(0, 100);
  $('event-list').replaceChildren(
    ...shown.map((item) => {
      const button = element('button', undefined, 'event');
      button.setAttribute('aria-pressed', String(item.packetId === selectedPacket));
      const heading = element('span', undefined, 'event-type');
      heading.append(
        element('span', labels[item.type] || item.type),
        element('span', '#' + item.packetId),
      );
      button.append(
        heading,
        element('span', item.description, 'event-description'),
        element('span', `Evidence: ${item.evidencePacketIds.join(', ')}`, 'event-ids'),
      );
      button.onclick = () => inspect(item.packetId, true);
      return button;
    }),
  );
  if (!shown.length)
    $('event-list').append(element('p', 'No derived events in this selection.', 'empty'));
  if (events.length > 100)
    $('event-list').append(
      element('p', 'First 100 events shown; report retains all events.', 'empty'),
    );
  const samples = current?.rttSamples || [],
    sample = samples.find(
      (item) => item.ackPacketId === selectedPacket || item.sentPacketId === selectedPacket,
    );
  if (sample) {
    $('elapsed-value').textContent = `${sample.milliseconds.toFixed(3)} ms`;
    $('elapsed-note').textContent =
      `Packets ${sample.sentPacketId} → ${sample.ackPacketId}. Capture-to-ACK elapsed; includes receiver and capture-vantage effects.`;
  } else {
    $('elapsed-value').textContent = samples.length ? `${samples.length}` : '—';
    $('elapsed-note').textContent = samples.length
      ? 'Unambiguous observed samples. Select a data or ACK packet for its elapsed value.'
      : 'No unambiguous sample in this selection.';
  }
}

function renderStream() {
  stream = null;
  $('stream-download').disabled = true;
  $('stream-preview').textContent = '';
  const current = connection();
  if (!current) {
    $('stream-status').textContent = 'Select a TCP connection first.';
    return;
  }
  $('stream-direction').options[0].textContent = `${shortEndpoint(current.endpoints[0])} to B`;
  $('stream-direction').options[1].textContent = `${shortEndpoint(current.endpoints[1])} to A`;
  try {
    stream = reassembleObserved(current, Number($('stream-direction').value), raw);
    $('stream-status').textContent =
      `${stream.bytes.length.toLocaleString()} contiguous observed bytes. ${stream.scope}`;
    const preview = new TextDecoder()
      .decode(stream.bytes.subarray(0, 1024))
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '·');
    $('stream-preview').textContent =
      preview + (stream.bytes.length > 1024 ? '\n[Preview limited to 1,024 bytes]' : '');
    $('stream-download').disabled = false;
  } catch (error) {
    $('stream-status').textContent = error.message;
  }
}

function render() {
  if (!capture) return;
  const current = connection(),
    matches = filteredPackets();
  page = Math.min(page, Math.max(0, Math.ceil(matches.length / PAGE) - 1));
  const rows = matches.slice(page * PAGE, page * PAGE + PAGE);
  if (selectedPacket === null && rows.length) selectedPacket = rows[0].id;
  $('connection-label').textContent = current
    ? `TCP ${current.id.slice(4)} · interface ${current.interfaceId} · epoch ${current.epoch}`
    : 'Capture overview';
  $('connection-title').textContent = current
    ? current.endpoints.map(shortEndpoint).join('  /  ')
    : `${capture.packets.length.toLocaleString()} captured packets`;
  $('connection-state').textContent = current?.state.replaceAll('_', ' ') || '';
  document
    .querySelectorAll('[data-view]')
    .forEach((button) =>
      button.setAttribute('aria-pressed', String(button.dataset.view === activeView)),
    );
  for (const view of ['sequence', 'packets', 'stream'])
    $(view + '-view').hidden = activeView !== view;
  $('page-info').textContent =
    `${matches.length ? page * PAGE + 1 : 0}–${Math.min(matches.length, (page + 1) * PAGE)} / ${matches.length.toLocaleString()} packets`;
  $('previous').disabled = page === 0;
  $('next').disabled = (page + 1) * PAGE >= matches.length;
  $('csv').disabled = !matches.length;
  ruler();
  renderLadder(rows);
  renderTable(rows);
  renderEvidence();
  renderBytes();
  if (activeView === 'stream') renderStream();
}

function inspect(id, reveal = false) {
  const packet = capture?.packets.find((item) => item.id === id);
  if (!packet) return;
  if (reveal) {
    const own = analysis.byPacket[id]?.connectionId;
    if (own) selectedConnection = own;
    $('packet-filter').value = 'all';
    activeView = 'sequence';
    const matches = filteredPackets();
    page = Math.max(0, Math.floor(matches.findIndex((item) => item.id === id) / PAGE));
    rail();
  }
  selectedPacket = id;
  bytePage = 0;
  render();
}

function renderBytes() {
  const packet = capture.packets.find((item) => item.id === selectedPacket);
  if (!packet) {
    $('packet-title').textContent = 'Packet bytes';
    $('packet-fields').replaceChildren();
    $('hex').replaceChildren();
    $('byte-range').textContent = 'No packet selected';
    $('byte-previous').disabled = true;
    $('byte-next').disabled = true;
    document.querySelectorAll('[data-region]').forEach((button) => {
      button.disabled = true;
    });
    return;
  }
  const decoded = analysis.byPacket[packet.id];
  $('packet-title').textContent = `Packet ${packet.id} · ${packet.protocol}`;
  const fields = [
    `${packet.capturedBytes} / ${packet.wireBytes} B`,
    `time ${packet.timestampNs ?? 'absent'} ns`,
    `section ${packet.section} / interface ${packet.interfaceId}`,
  ];
  if (packet.tcp)
    fields.push(
      `seq ${packet.tcp.sequence}`,
      `ack ${packet.tcp.acknowledgment}`,
      `window ${packet.tcp.window}${decoded?.scaledWindow !== null && decoded?.scaledWindow !== undefined ? ` (${decoded.scaledWindow} scaled)` : ''}`,
    );
  fields.push(...packet.warnings, ...(decoded?.options.warnings || []));
  $('packet-fields').replaceChildren(...fields.map((value) => element('span', value)));
  document.querySelectorAll('[data-region]').forEach((button) => {
    button.setAttribute('aria-pressed', String(button.dataset.region === region));
    button.disabled = button.dataset.region !== 'frame' && packet.payloadOffset === undefined;
  });
  bytePage = Math.min(bytePage, Math.max(0, Math.ceil(packet.capturedBytes / 256) - 1));
  const start = bytePage * 256,
    end = Math.min(packet.capturedBytes, start + 256),
    rows = [];
  for (let offset = start; offset < end; offset += 16) {
    const row = element('div', undefined, 'hex-row'),
      bytes = raw.subarray(
        packet.dataOffset + offset,
        packet.dataOffset + Math.min(end, offset + 16),
      );
    const group = element('span', undefined, 'hex-bytes');
    for (let i = 0; i < 16; i++) {
      const byte = element('span', i < bytes.length ? bytes[i].toString(16).padStart(2, '0') : '');
      const at = offset + i;
      byte.classList.toggle(
        'active',
        i < bytes.length &&
          ((region === 'tcp' && at >= packet.transportOffset && at < packet.payloadOffset) ||
            (region === 'payload' &&
              at >= packet.payloadOffset &&
              at < packet.payloadOffset + packet.capturedPayloadBytes)),
      );
      group.append(byte);
    }
    row.append(
      element('span', offset.toString(16).padStart(6, '0'), 'hex-offset'),
      group,
      element(
        'span',
        [...bytes]
          .map((value) => (value >= 32 && value <= 126 ? String.fromCharCode(value) : '.'))
          .join(''),
        'hex-ascii',
      ),
    );
    rows.push(row);
  }
  $('hex').replaceChildren(...rows);
  $('byte-range').textContent = `${start}–${end} / ${packet.capturedBytes} bytes`;
  $('byte-previous').disabled = bytePage === 0;
  $('byte-next').disabled = end >= packet.capturedBytes;
}

function metadata() {
  if (!capture) return;
  const values = [
    ['File', source.name],
    ['SHA-256', source.sha256],
    ['Container', capture.container],
    ['Sections', capture.sections],
    [
      'Exact timing',
      'PCAPNG rational timestamps retained; decimal nanosecond field is floored. Simple Packet Blocks are untimed.',
    ],
    [
      'Limits',
      '8 MB / 10,000 packets / 50,000 blocks / 1,024 interfaces / 2,000,000 overlap comparisons',
    ],
    ...capture.interfaces.map((item) => [
      `Interface ${item.section}:${item.id}`,
      `${item.name} · link ${item.linkType} · snaplen ${item.snaplen}${item.unitsPerSecond ? ` · ${item.unitsPerSecond} ticks/s · offset ${item.offsetSeconds}s` : ''}`,
    ]),
  ];
  $('metadata-fields').replaceChildren(
    ...values.map(([key, value]) => {
      const row = element('div');
      row.append(element('dt', key), element('dd', value));
      return row;
    }),
  );
  $('metadata-notices').textContent = [
    ...capture.notices,
    ...analysis.caveats,
    analysis.analysisLimited
      ? 'Overlap comparison budget reached; affected stream exports are disabled.'
      : '',
  ]
    .filter(Boolean)
    .join(' ');
  $('metadata').showModal();
}

async function load(read, name, origin) {
  const ticket = ++revision;
  worker?.terminate();
  worker = null;
  $('cancel').hidden = false;
  document.body.dataset.state = 'reading';
  $('status').textContent = `Reading ${name}…`;
  try {
    const candidate = new Uint8Array(await read());
    if (ticket !== revision) return;
    if (!candidate.length || candidate.length > MAX_BYTES)
      throw Error('Capture must contain 1 byte to 8 MB.');
    const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', candidate))]
      .map((value) => value.toString(16).padStart(2, '0'))
      .join('');
    if (ticket !== revision) return;
    worker = new Worker('./worker.js', { type: 'module' });
    worker.onmessage = ({ data }) => {
      if (ticket !== revision) return;
      worker.terminate();
      worker = null;
      $('cancel').hidden = true;
      if (data.error) {
        document.body.dataset.state = capture ? 'ready' : 'empty';
        $('status').textContent = `Read failed: ${data.error} Previous capture retained.`;
        return;
      }
      capture = data.result;
      analysis = data.analysis;
      raw = candidate;
      source = { name, sha256: digest, origin };
      selectedConnection = analysis.connections[0]?.id || null;
      selectedPacket = null;
      page = 0;
      bytePage = 0;
      region = 'frame';
      activeView = selectedConnection ? 'sequence' : 'packets';
      $('packet-filter').value = 'all';
      $('capture-name').textContent = name;
      $('capture-format').textContent = capture.container;
      $('capture-size').textContent =
        `${size(raw.length)} · ${capture.packets.length.toLocaleString()} packets`;
      $('status').textContent =
        `${capture.packets.length.toLocaleString()} packets decoded in ${data.milliseconds.toFixed(1)} ms · ${analysis.events.length} derived events${analysis.analysisLimited ? ' · analysis budget reached' : ''}`;
      $('source-note').textContent =
        origin === 'controlled'
          ? 'Actual isolated loopback capture · generated public payloads · no external traffic'
          : origin === 'synthetic'
            ? 'Synthetic edge-case fixture · documentation-only addresses'
            : 'Local file · never uploaded';
      $('capture-summary').replaceChildren(
        ...[
          ['Duration', `${capture.summary.durationMs.toFixed(3)} ms`],
          ['Captured', size(capture.summary.capturedBytes)],
          ['Truncated', capture.summary.truncated],
          ['Untimed', capture.summary.untimed],
        ].map(([key, value]) => {
          const row = element('div', undefined, 'summary-line');
          row.append(element('span', key), element('span', value));
          return row;
        }),
      );
      $('export').disabled = false;
      document.body.dataset.state = 'ready';
      rail();
      render();
    };
    worker.onerror = (event) => {
      if (ticket === revision) {
        worker?.terminate();
        worker = null;
        $('cancel').hidden = true;
        document.body.dataset.state = capture ? 'ready' : 'empty';
        $('status').textContent = `Reader failed: ${event.message}`;
      }
    };
    const buffer = candidate.slice().buffer;
    worker.postMessage(buffer, [buffer]);
  } catch (error) {
    if (ticket !== revision) return;
    $('cancel').hidden = true;
    document.body.dataset.state = capture ? 'ready' : 'empty';
    $('status').textContent = `Read failed: ${error.message} Previous capture retained.`;
  }
}

function download(blob, name) {
  const url = URL.createObjectURL(blob),
    anchor = element('a');
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
$('sample').onclick = () =>
  load(
    async () => {
      const response = await fetch('./captures/local-tcp.pcapng');
      if (!response.ok) throw Error('Bundled capture is unavailable.');
      return response.arrayBuffer();
    },
    'local-tcp.pcapng',
    'controlled',
  );
$('file').onchange = (event) => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  if (file.size > MAX_BYTES) {
    revision++;
    worker?.terminate();
    worker = null;
    $('cancel').hidden = true;
    document.body.dataset.state = capture ? 'ready' : 'empty';
    $('status').textContent = 'File exceeds 8 MB. Previous capture retained.';
    return;
  }
  load(() => file.arrayBuffer(), file.name, 'local');
};
$('cancel').onclick = () => {
  revision++;
  worker?.terminate();
  worker = null;
  $('cancel').hidden = true;
  document.body.dataset.state = capture ? 'ready' : 'empty';
  $('status').textContent = 'Read cancelled. Previous capture retained.';
};
$('search').oninput = () => {
  if (capture) rail();
};
$('all-packets').onclick = () => {
  if (capture) selectConnection(null);
};
$('packet-filter').onchange = () => {
  page = 0;
  selectedPacket = null;
  render();
};
document.querySelectorAll('[data-view]').forEach(
  (button) =>
    (button.onclick = () => {
      activeView = button.dataset.view;
      render();
    }),
);
document.querySelectorAll('[data-region]').forEach(
  (button) =>
    (button.onclick = () => {
      region = button.dataset.region;
      const packet = capture?.packets.find((item) => item.id === selectedPacket);
      bytePage =
        region === 'tcp'
          ? Math.floor((packet?.transportOffset || 0) / 256)
          : region === 'payload'
            ? Math.floor((packet?.payloadOffset || 0) / 256)
            : 0;
      renderBytes();
    }),
);
$('previous').onclick = () => {
  page--;
  render();
};
$('next').onclick = () => {
  page++;
  render();
};
$('byte-previous').onclick = () => {
  bytePage--;
  renderBytes();
};
$('byte-next').onclick = () => {
  bytePage++;
  renderBytes();
};
$('stream-direction').onchange = renderStream;
$('stream-download').onclick = () => {
  if (stream)
    download(
      new Blob([stream.bytes], { type: 'application/octet-stream' }),
      `packet-porch-${selectedConnection}-direction${$('stream-direction').value}.bin`,
    );
};
$('csv').onclick = () => {
  if (capture)
    download(
      new Blob([packetsCSV(filteredPackets())], { type: 'text/csv' }),
      'packet-porch-filtered.csv',
    );
};
$('export').onclick = () => {
  if (capture)
    download(
      new Blob(
        [JSON.stringify({ schema: 'packet-porch/report-v2', source, capture, analysis }, null, 2)],
        { type: 'application/json' },
      ),
      'packet-porch-report.json',
    );
};
$('capture-details').onclick = metadata;
$('metadata-close').onclick = () => $('metadata').close();
const edge = element('button', 'Load synthetic edge cases');
edge.onclick = () => {
  $('metadata').close();
  load(() => demoCapture(), 'synthetic-edge-cases.pcap', 'synthetic');
};
$('metadata').append(edge);
$('sample').click();
