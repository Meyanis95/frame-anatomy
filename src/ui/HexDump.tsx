/**
 * The hex pane, always on screen. The current step lights its bytes (one tone
 * per mark), everything else greys out, and hovering a byte selects its field.
 */
import { memo, useEffect, useMemo, useRef } from 'react';
import type { Span } from '../core/rlp';
import type { Mark } from './steps';

interface Props {
  bytes: Uint8Array;
  marks: Mark[];
  /** grey out bytes that carry no mark */
  dim: boolean;
  hover: Span | null;
  onHover: (offset: number | null) => void;
}

const BYTES_PER_ROW = 16;
const ROW_PX = 20;

interface RowProps {
  start: number;
  bytes: Uint8Array;
  tones: string[];
  dim: boolean;
  /** hovered range clipped to this row, or -1 */
  hoverStart: number;
  hoverEnd: number;
  onHover: (offset: number | null) => void;
}

const Row = memo(function Row({ start, bytes, tones, dim, hoverStart, hoverEnd, onHover }: RowProps) {
  const end = Math.min(start + BYTES_PER_ROW, bytes.length);
  const cells = [];
  for (let off = start; off < end; off++) {
    const tone = tones[off];
    const hovered = off >= hoverStart && off < hoverEnd;
    cells.push(
      <span key={off} onMouseEnter={() => onHover(off)} className={`hx ${tone ? `t-${tone}` : dim ? 'hx-dim' : ''}${hovered ? ' hx-hover' : ''}`}>
        {bytes[off]!.toString(16).padStart(2, '0')}
      </span>,
    );
  }
  return (
    <div className="whitespace-nowrap h-5 leading-5">
      <span className="text-faint pr-3 select-none">{start.toString(16).padStart(4, '0')}</span>
      {cells}
    </div>
  );
});

export function HexDump({ bytes, marks, dim, hover, onHover }: Props) {
  const box = useRef<HTMLDivElement>(null);

  const tones = useMemo(() => {
    const t = new Array<string>(bytes.length).fill('');
    for (const m of marks) for (let i = m.span.start; i < m.span.end && i < t.length; i++) t[i] = m.tone;
    return t;
  }, [bytes, marks]);

  const rows = useMemo(() => {
    const out: number[] = [];
    for (let i = 0; i < bytes.length; i += BYTES_PER_ROW) out.push(i);
    return out;
  }, [bytes]);

  // bring the step's first marked byte into view
  useEffect(() => {
    const el = box.current;
    const first = marks[0];
    if (!el || !first) return;
    const top = Math.floor(first.span.start / BYTES_PER_ROW) * ROW_PX;
    if (top < el.scrollTop || top > el.scrollTop + el.clientHeight - 3 * ROW_PX) el.scrollTo({ top: Math.max(0, top - 2 * ROW_PX), behavior: 'smooth' });
  }, [marks]);

  return (
    <div ref={box} className="overflow-auto max-h-[40vh] lg:max-h-[calc(100vh-22rem)] select-text" onMouseLeave={() => onHover(null)}>
      {rows.map((start) => {
        const overlaps = hover !== null && hover.start < start + BYTES_PER_ROW && hover.end > start;
        return (
          <Row
            key={start}
            start={start}
            bytes={bytes}
            tones={tones}
            dim={dim}
            hoverStart={overlaps ? hover.start : -1}
            hoverEnd={overlaps ? hover.end : -1}
            onHover={onHover}
          />
        );
      })}
    </div>
  );
}
