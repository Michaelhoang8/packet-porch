import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { parseCapture } from '../container.js';
import { analyzeTCP, reassembleObserved } from '../tcp.js';

const raw = readFileSync(process.argv[2] || 'captures/local-tcp.pcapng');
const capture = parseCapture(raw),
  analysis = analyzeTCP(capture, raw),
  streams = [];
for (const connection of analysis.connections)
  for (let direction = 0; direction < 2; direction++) {
    try {
      const stream = reassembleObserved(connection, direction, raw);
      streams.push({
        connectionId: connection.id,
        endpoints: connection.endpoints,
        direction,
        bytes: stream.bytes.length,
        sha256: createHash('sha256').update(stream.bytes).digest('hex'),
      });
    } catch (error) {
      streams.push({ connectionId: connection.id, direction, unavailable: error.message });
    }
  }
process.stdout.write(
  JSON.stringify({
    source_sha256: createHash('sha256').update(raw).digest('hex'),
    capture,
    analysis,
    streams,
  }),
);
