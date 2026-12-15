import type { CoreAgent } from "./CoreScene";
import { STATE_COLOR } from "../lib/tokens";

/** 2D radial rendering used when WebGL is unavailable. Same data, same interactions. */
export default function CoreFallback({ agents, onHover, onSelect }: { agents: CoreAgent[]; onHover: (k: string | null) => void; onSelect: (k: string) => void }) {
  const list = [...agents].sort((a, b) => a.number - b.number);
  return (
    <svg viewBox="-200 -150 400 300" className="h-full w-full" role="img" aria-label="CYBERNOVA agent topology (2D fallback)">
      <circle r="62" fill="none" stroke="#D98B5F" strokeOpacity=".4" strokeDasharray="3 5" />
      <circle r="110" fill="none" stroke="#C8F25C" strokeOpacity=".2" />
      <polygon points="0,-26 23,-13 23,13 0,26 -23,13 -23,-13" fill="#A8643C" stroke="#C8F25C" strokeWidth="1.5" />
      <circle r="8" fill="#C8F25C" />
      {list.map((a, i) => {
        const ang = (i / list.length) * Math.PI * 2 - Math.PI / 2;
        const x = Math.cos(ang) * 110, y = Math.sin(ang) * 80, c = STATE_COLOR[a.state];
        return (
          <g key={a.key} tabIndex={0} role="button" aria-label={`${a.name} ${a.state}`} className="cursor-pointer outline-none"
            onMouseEnter={() => onHover(a.key)} onMouseLeave={() => onHover(null)} onFocus={() => onHover(a.key)} onBlur={() => onHover(null)}
            onClick={() => onSelect(a.key)} onKeyDown={(e) => e.key === "Enter" && onSelect(a.key)}>
            <line x1="0" y1="0" x2={x} y2={y} stroke={c} strokeOpacity=".35" />
            <rect x={x - 9} y={y - 9} width="18" height="18" transform={`rotate(45 ${x} ${y})`} fill={c} fillOpacity={a.state === "idle" ? 0.25 : 0.85} stroke={c} />
            <text x={x} y={y + 24} textAnchor="middle" fontSize="8" fill="#ECE7DC" fontFamily="monospace" letterSpacing="1.5">{a.name}</text>
          </g>
        );
      })}
    </svg>
  );
}
