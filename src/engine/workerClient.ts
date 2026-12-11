import { DeobfuscationResult, ObfuscatorProfileId } from '../types/deobfuscator';
import { runDeobfuscationPipeline } from './pipeline';

export function deobfuscateAsync(
  code: string,
  title: string,
  profileId: ObfuscatorProfileId
): Promise<DeobfuscationResult> {
  return new Promise((resolve, reject) => {
    try {
      const worker = new Worker(new URL('./deobfuscate.worker.ts', import.meta.url), {
        type: 'module',
      });
      const requestId = `req_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;

      const timeoutId = window.setTimeout(() => {
        worker.terminate();
        reject(new Error('Deobfuscation exceeded 25s worker timeout.'));
      }, 25000);

      worker.onmessage = (
        event: MessageEvent<{
          requestId: string;
          ok: boolean;
          result?: DeobfuscationResult;
          error?: string;
        }>
      ) => {
        if (event.data.requestId !== requestId) return;
        window.clearTimeout(timeoutId);
        worker.terminate();
        if (event.data.ok && event.data.result) {
          resolve(event.data.result);
        } else {
          reject(new Error(event.data.error || 'Worker analysis failed'));
        }
      };

      worker.onerror = () => {
        window.clearTimeout(timeoutId);
        worker.terminate();
        try {
          resolve(runDeobfuscationPipeline(code, title, profileId));
        } catch (err) {
          reject(err);
        }
      };

      worker.postMessage({ requestId, code, title, profileId });
    } catch {
      try {
        resolve(runDeobfuscationPipeline(code, title, profileId));
      } catch (err) {
        reject(err);
      }
    }
  });
}
