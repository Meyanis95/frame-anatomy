/** The decoded field tree: hovering a node highlights its bytes and vice versa. */
import type { FieldNode } from '../core/frametx';
import type { Span } from '../core/rlp';

interface Props {
  node: FieldNode;
  depth?: number;
  highlightPath: string | null;
  onHover: (span: Span | null, path: string | null) => void;
}

export function FieldTree({ node, depth = 0, highlightPath, onHover }: Props) {
  const isHl = highlightPath === node.path;
  return (
    <div>
      <div
        onMouseEnter={() => onHover(node.span, node.path)}
        onMouseLeave={() => onHover(null, null)}
        className={`flex items-baseline gap-2 py-[1px] rounded-sm cursor-crosshair pr-2 ${isHl ? 'bg-hl' : 'hover:bg-panel2'}`}
        style={{ paddingLeft: `${depth * 14 + 4}px` }}
      >
        <span className={`shrink-0 ${node.children ? 'text-accent' : 'text-dim'}`}>{node.label}</span>
        {node.value !== undefined && <span className="text-ink break-all">{node.value}</span>}
        {node.note && <span className="text-faint italic shrink-0">— {node.note}</span>}
        <span className="ml-auto text-faint shrink-0">
          [{node.span.start}..{node.span.end})
        </span>
      </div>
      {node.children?.map((c) => (
        <FieldTree key={c.path} node={c} depth={depth + 1} highlightPath={highlightPath} onHover={onHover} />
      ))}
    </div>
  );
}
