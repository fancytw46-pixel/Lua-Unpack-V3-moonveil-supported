import { DeobfuscationResult, DeobfuscationStageId, HistoryEntry } from '../types/deobfuscator';

const STORAGE_KEY = 'luaunpack_history_v1';
const MAX_HISTORY_ITEMS = 20;
const MAX_SNAPSHOT_CHARS = 120_000;

export function loadHistory(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveHistoryEntry(
  result: DeobfuscationResult,
  selectedStageId: DeobfuscationStageId
): HistoryEntry[] {
  const existing = loadHistory();
  const stage = result.stages[selectedStageId];

  const entry: HistoryEntry = {
    id: result.jobId,
    title: result.title,
    createdAt: result.createdAt,
    obfuscatorProfile: result.obfuscatorProfile,
    detectedSignature: result.diagnostics.detectedSignature,
    inputBytes: result.inputBytes,
    decodedStringCount: result.decodedConstants.length,
    traceEventCount: result.traceEvents.length,
    selectedStageId,
    inputSnippet: result.inputCode.slice(0, 200),
    inputCode: result.inputCode.slice(0, MAX_SNAPSHOT_CHARS),
    selectedOutputCode: stage.code.slice(0, MAX_SNAPSHOT_CHARS),
  };

  const filtered = existing.filter((item) => item.id !== entry.id);
  const next = [entry, ...filtered].slice(0, MAX_HISTORY_ITEMS);

  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // If quota exceeded on large payloads, trim down to 5 most recent items
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next.slice(0, 5)));
    } catch {
      // Ignore storage quota errors cleanly
    }
  }
  return next;
}

export function updateHistorySelection(
  jobId: string,
  selectedStageId: DeobfuscationStageId,
  selectedOutputCode: string
): HistoryEntry[] {
  const existing = loadHistory();
  const next = existing.map((item) =>
    item.id === jobId
      ? {
          ...item,
          selectedStageId,
          selectedOutputCode: selectedOutputCode.slice(0, MAX_SNAPSHOT_CHARS),
        }
      : item
  );
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore
  }
  return next;
}

export function deleteHistoryEntry(id: string): HistoryEntry[] {
  const next = loadHistory().filter((item) => item.id !== id);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore
  }
  return next;
}

export function clearHistory(): HistoryEntry[] {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
  return [];
}

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
