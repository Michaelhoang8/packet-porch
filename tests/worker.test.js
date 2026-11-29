import test from 'node:test';
import assert from 'node:assert/strict';
import { Worker } from 'node:worker_threads';
import { readFileSync } from 'node:fs';
import { parseCapture } from '../container.js';
import { analyzeTCP } from '../tcp.js';

// Execute the actual browser worker module in Node's thread transport.
// This checks structured cloning/transfer and error boundaries, not browser UI.
async function runWorker(bytes) {
  const moduleURL = new URL('../worker.js', import.meta.url).href;
  const worker = new Worker(
    `
    const { parentPort } = require('node:worker_threads');
    globalThis.self = { postMessage: value => parentPort.postMessage(value) };
    import(${JSON.stringify(moduleURL)}).then(() => {
      parentPort.on('message', data => self.onmessage({ data }));
      parentPort.postMessage({ ready: true });
    });
  `,
    { eval: true },
  );
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error('Worker timeout')), 10000);
      worker.on('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      worker.on('message', (message) => {
        if (message.ready) {
          worker.postMessage(bytes.buffer, [bytes.buffer]);
          assert.equal(bytes.byteLength, 0);
        } else {
          clearTimeout(timer);
          resolve(message);
        }
      });
    });
  } finally {
    await worker.terminate();
  }
}

test('real worker transfers capture bytes and returns identical structured analysis', async () => {
  const raw = new Uint8Array(
    readFileSync(new URL('../captures/local-tcp.pcapng', import.meta.url)),
  );
  const capture = parseCapture(raw),
    analysis = analyzeTCP(capture, raw);
  const output = await runWorker(raw);
  assert.deepEqual(output.result, capture);
  assert.deepEqual(output.analysis, analysis);
  assert.ok(output.milliseconds >= 0 && Number.isFinite(output.milliseconds));
});

test('real worker reports invalid input without partial capture results', async () => {
  const output = await runWorker(new Uint8Array(64));
  assert.equal(typeof output.error, 'string');
  assert.equal(output.result, undefined);
  assert.equal(output.analysis, undefined);
});
