import { parsePCAP } from './core.js';
self.onmessage = ({ data }) => {
  try {
    const start = performance.now(),
      result = parsePCAP(data);
    self.postMessage({ result, milliseconds: performance.now() - start });
  } catch (error) {
    self.postMessage({ error: error.message });
  }
};
