import { parseCapture } from './container.js';
import { analyzeTCP } from './tcp.js';
self.onmessage = ({ data }) => {
  try {
    const started = performance.now(),
      bytes = new Uint8Array(data);
    const result = parseCapture(bytes),
      analysis = analyzeTCP(result, bytes);
    self.postMessage({ result, analysis, milliseconds: performance.now() - started });
  } catch (error) {
    self.postMessage({ error: error.message });
  }
};
