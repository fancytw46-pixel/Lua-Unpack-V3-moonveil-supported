import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Check, Copy, Search } from 'lucide-react';
import { tokenizeLua } from '../engine/luaLexer';

interface CodeViewerProps {
  code: string;
  highlightQuery?: string;
  heightClass?: string;
  externalScrollTop?: number;
  onScrollTopChange?: (scrollTop: number) => void;
  title?: string;
  subtitle?: string;
  headerActions?: React.ReactNode;
}

const LINE_HEIGHT = 21;
const OVERSCAN = 14;

function renderHighlightedLine(line: string, highlightQuery?: string): React.ReactNode {
  if (!line) return '\u00A0';
  // Cap token highlighting per single mega-line for safety
  if (line.length > 2500) {
    return <span className="text-slate-300">{line}</span>;
  }

  const tokens = tokenizeLua(line);
  const queryLower = highlightQuery?.trim().toLowerCase() || '';

  return tokens.map((tok, idx) => {
    let cls = 'text-slate-200';
    if (tok.type === 'comment') cls = 'text-slate-500 italic';
    else if (tok.type === 'string') cls = 'text-amber-300';
    else if (tok.type === 'number') cls = 'text-sky-300';
    else if (tok.type === 'keyword') cls = 'text-emerald-400 font-medium';
    else if (tok.type === 'operator') cls = 'text-cyan-300';
    else if (tok.type === 'punctuation') cls = 'text-slate-400';

    if (queryLower && tok.value.toLowerCase().includes(queryLower)) {
      return (
        <span key={idx} className={`${cls} bg-emerald-500/25 ring-1 ring-emerald-400/50 rounded-xs`}>
          {tok.value}
        </span>
      );
    }

    return (
      <span key={idx} className={cls}>
        {tok.value}
      </span>
    );
  });
}

export const CodeViewer: React.FC<CodeViewerProps> = ({
  code,
  highlightQuery = '',
  heightClass = 'h-[520px]',
  externalScrollTop,
  onScrollTopChange,
  title,
  subtitle,
  headerActions,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(520);
  const [copied, setCopied] = useState(false);
  const [localSearch, setLocalSearch] = useState('');

  const lines = useMemo(() => code.split('\n'), [code]);
  const activeQuery = (localSearch || highlightQuery).trim();

  const matchingLineIndices = useMemo(() => {
    if (!activeQuery) return [];
    const q = activeQuery.toLowerCase();
    const matches: number[] = [];
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].toLowerCase().includes(q)) {
        matches.push(i);
        if (matches.length >= 200) break;
      }
    }
    return matches;
  }, [lines, activeQuery]);

  const [matchCursor, setMatchCursor] = useState(0);

  useEffect(() => {
    setMatchCursor(0);
  }, [activeQuery, code]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setViewportHeight(entry.contentRect.height);
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    if (
      externalScrollTop !== undefined &&
      containerRef.current &&
      Math.abs(containerRef.current.scrollTop - externalScrollTop) > 2
    ) {
      containerRef.current.scrollTop = externalScrollTop;
      setScrollTop(externalScrollTop);
    }
  }, [externalScrollTop]);

  const handleScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const top = e.currentTarget.scrollTop;
    setScrollTop(top);
    onScrollTopChange?.(top);
  };

  const jumpToLine = (lineIndex: number) => {
    if (!containerRef.current) return;
    const targetTop = Math.max(0, lineIndex * LINE_HEIGHT - viewportHeight / 3);
    containerRef.current.scrollTop = targetTop;
    setScrollTop(targetTop);
  };

  const handleNextMatch = () => {
    if (matchingLineIndices.length === 0) return;
    const nextIdx = (matchCursor + 1) % matchingLineIndices.length;
    setMatchCursor(nextIdx);
    jumpToLine(matchingLineIndices[nextIdx]);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard permission errors
    }
  };

  const totalHeight = lines.length * LINE_HEIGHT;
  const startIndex = Math.max(0, Math.floor(scrollTop / LINE_HEIGHT) - OVERSCAN);
  const visibleCount = Math.ceil(viewportHeight / LINE_HEIGHT) + OVERSCAN * 2;
  const endIndex = Math.min(lines.length, startIndex + visibleCount);

  const visibleSlice = useMemo(() => lines.slice(startIndex, endIndex), [lines, startIndex, endIndex]);
  const gutterWidthCh = Math.max(3, String(lines.length).length + 1);

  return (
    <div className="flex flex-col bg-[#0E1420] border border-[#1F2937] rounded-lg overflow-hidden">
      {(title || headerActions) && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 bg-[#111827] border-b border-[#1F2937]">
          <div className="min-w-0">
            {title && (
              <div className="text-sm font-semibold text-slate-100 truncate">{title}</div>
            )}
            {subtitle && (
              <div className="text-xs text-slate-400 tabular-nums truncate">{subtitle}</div>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <div className="relative flex items-center">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 pointer-events-none" />
              <input
                type="text"
                value={localSearch}
                onChange={(e) => setLocalSearch(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleNextMatch();
                }}
                placeholder="Find in code..."
                className="w-36 sm:w-44 pl-8 pr-2 py-1 text-xs bg-[#0B0F17] border border-[#273244] rounded text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500/60"
              />
              {activeQuery && (
                <button
                  type="button"
                  onClick={handleNextMatch}
                  className="ml-1.5 px-2 py-1 text-[11px] font-mono tabular-nums text-emerald-300 bg-[#1A2234] hover:bg-[#232D45] rounded whitespace-nowrap shrink-0"
                >
                  {matchingLineIndices.length > 0
                    ? `${matchCursor + 1}/${matchingLineIndices.length}`
                    : '0'}
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-200 bg-[#1A2234] hover:bg-[#243047] border border-[#273244] rounded transition-colors whitespace-nowrap shrink-0"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            {headerActions}
          </div>
        </div>
      )}

      <div
        ref={containerRef}
        onScroll={handleScroll}
        className={`relative overflow-auto font-mono text-[12.5px] leading-[21px] ${heightClass}`}
      >
        <div style={{ height: `${totalHeight}px`, position: 'relative' }}>
          <div
            style={{
              transform: `translateY(${startIndex * LINE_HEIGHT}px)`,
              willChange: 'transform',
            }}
          >
            {visibleSlice.map((line, offset) => {
              const lineNum = startIndex + offset + 1;
              const isMatch =
                activeQuery.length > 0 && line.toLowerCase().includes(activeQuery.toLowerCase());
              return (
                <div
                  key={lineNum}
                  className={`flex px-3 hover:bg-slate-800/35 ${
                    isMatch ? 'bg-emerald-500/10' : ''
                  }`}
                  style={{ height: `${LINE_HEIGHT}px` }}
                >
                  <span
                    className="select-none shrink-0 text-right pr-3 text-slate-600 tabular-nums border-r border-[#1F2937]/70 mr-3"
                    style={{ width: `${gutterWidthCh + 1}ch` }}
                  >
                    {lineNum}
                  </span>
                  <span className="whitespace-pre text-slate-200">
                    {renderHighlightedLine(line, activeQuery)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
