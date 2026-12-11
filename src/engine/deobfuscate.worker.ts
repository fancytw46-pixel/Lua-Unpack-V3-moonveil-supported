import { ObfuscatorProfileId } from '../types/deobfuscator';
import { runDeobfuscationPipeline } from './pipeline';

self.onmessage = (
  event: MessageEvent<{
    requestId: string;
    code: string;
    title: string;
    profileId: ObfuscatorProfileId;
  }>
) => {
  const { requestId, code, title, profileId } = event.data;
  try {
    const result = runDeobfuscationPipeline(code, title, profileId);
    self.postMessage({ requestId, ok: true, result });
  } catch (err) {
    self.postMessage({
      requestId,
      ok: false,
      error: err instanceof Error ? err.message : 'Deobfuscation worker failed',
    });
  }
};
