import { Suspense, lazy, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { usePrefersReducedMotion, webglAvailable } from "../hooks/useMotion";
import type { Agent } from "../lib/api";
import { STATE_COLOR } from "../lib/tokens";
import CoreFallback from "../three/CoreFallback";
import { Loading, StateGlyph } from "./ui";

const CoreScene = lazy(() => import("../three/CoreScene"));

export default function CoreStage({ agents }: { agents: Agent[] }) {
  const reduced = usePrefersReducedMotion();
  const gl = useMemo(() => webglAvailable(), []);
  const [hover, setHover] = useState<string | null>(null);
  const nav = useNavigate();
  const core = useMemo(() => agents.map((a) => ({ key: a.key, name: a.name, number: a.number, state: a.state })), [agents]);
  const h = agents.find((a) => a.key === hover);
  const onSelect = (k: string) => nav(`/agents?agent=${k}`);
  return (
    <div className="relative h-[min(62vh,520px)] min-h-[340px] w-full overflow-hidden">
      <div className="absolute inset-0">
        {gl ? (
          <Suspense fallback={<Loading label="Initialising core" />}>
            <CoreScene agents={core} reduced={reduced} onHover={setHover} onSelect={onSelect} />
          </Suspense>
        ) : (
          <CoreFallback agents={core} onHover={setHover} onSelect={onSelect} />
        )}
      </div>
      {!gl && <div className="label absolute left-3 top-3 text-amber">WebGL unavailable — 2D topology</div>}
      {h && (
        <div className="hud pointer-events-none absolute left-3 top-3 w-64 bg-obsidian/90 p-3" role="status">
          <div className="flex items-center justify-between"><span className="font-display text-sm tracking-widest">{h.name}</span><StateGlyph state={h.state} showLabel /></div>
          <div className="label mt-1">{h.role}</div>
          <p className="mt-2 text-xs text-silver">{h.description}</p>
          <div className="num mt-2 text-[11px] text-silver">{h.config.model}</div>
        </div>
      )}
      <ul className="absolute bottom-2 left-2 right-2 flex flex-wrap justify-center gap-x-1 gap-y-1" aria-label="Agent states">
        {agents.map((a) => (
          <li key={a.key}>
            <button onClick={() => onSelect(a.key)} onMouseEnter={() => setHover(a.key)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(a.key)} onBlur={() => setHover(null)}
              className="flex items-center gap-2 border border-line bg-obsidian/70 px-2.5 py-1 backdrop-blur hover:border-cyan/50" aria-label={`${a.name}: ${a.state}`}>
              <StateGlyph state={a.state} size={8} />
              <span className="font-mono text-[10px] uppercase tracking-widest" style={{ color: a.state === "idle" ? undefined : STATE_COLOR[a.state] }}>{a.name}</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
