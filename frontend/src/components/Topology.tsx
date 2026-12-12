import { useMemo, useState } from "react";
import type { Asset } from "../lib/api";

const LAYERS: { id: string; label: string; types: string[] }[] = [
  { id: "edge", label: "EDGE / NETWORK", types: ["load_balancer", "security_group", "firewall_rule", "network"] },
  { id: "compute", label: "COMPUTE", types: ["compute_instance", "container", "kubernetes_workload", "linux_host"] },
  { id: "data", label: "DATA", types: ["database", "storage_bucket"] },
  { id: "identity", label: "IDENTITY", types: ["iam_policy", "iam_user", "iam_account", "other"] },
];

export default function Topology({ assets, onSelect, selected }: { assets: Asset[]; onSelect: (id: string) => void; selected?: string | null }) {
  const [hover, setHover] = useState<string | null>(null);
  const W = 920, rowH = 62;
  const { nodes, edges, H } = useMemo(() => {
    const pos = new Map<string, { x: number; y: number; a: Asset }>();
    let maxRows = 1;
    LAYERS.forEach((L, li) => {
      const items = assets.filter((a) => (L.types.includes(a.asset_type) || (L.id === "identity" && !LAYERS.some((x) => x.types.includes(a.asset_type)))));
      maxRows = Math.max(maxRows, items.length);
      items.forEach((a, i) => pos.set(a.name, { x: 80 + li * ((W - 160) / (LAYERS.length - 1)), y: 56 + i * rowH, a }));
    });
    const es: { from: string; to: string; type: string }[] = [];
    assets.forEach((a) => a.relationships?.forEach((r) => pos.has(r.target) && es.push({ from: a.name, to: r.target, type: r.type })));
    return { nodes: [...pos.entries()], edges: es, H: 70 + maxRows * rowH };
  }, [assets]);
  const pos = new Map(nodes.map(([n, v]) => [n, v]));
  const neighbours = new Set<string>();
  if (hover) { neighbours.add(hover); edges.forEach((e) => { if (e.from === hover) neighbours.add(e.to); if (e.to === hover) neighbours.add(e.from); }); }
  const dim = (n: string) => (hover && !neighbours.has(n) ? 0.2 : 1);
  return (
    <div className="overflow-x-auto">
      <svg viewBox={`0 0 ${W} ${H}`} className="min-w-[640px] w-full" role="group" aria-label="Infrastructure topology">
        {LAYERS.map((L, li) => <text key={L.id} x={80 + li * ((W - 160) / (LAYERS.length - 1))} y={18} textAnchor="middle" fontSize="9" letterSpacing="2.5" fill="#8D9AAA" fontFamily="monospace">{L.label}</text>)}
        <defs><marker id="arr" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 8 4 0 8z" fill="#8B5CF6" /></marker></defs>
        {edges.map((e, i) => {
          const a = pos.get(e.from)!, b = pos.get(e.to)!;
          const on = hover && (e.from === hover || e.to === hover);
          const mx = (a.x + b.x) / 2;
          return <path key={i} d={`M${a.x + 70} ${a.y} C${mx} ${a.y}, ${mx} ${b.y}, ${b.x - 70} ${b.y}`} fill="none" stroke={on ? "#00E5FF" : "#8B5CF6"} strokeOpacity={hover ? (on ? 0.9 : 0.08) : 0.4} strokeWidth={on ? 1.6 : 1} markerEnd="url(#arr)"><title>{`${e.from} ${e.type} ${e.to}`}</title></path>;
        })}
        {nodes.map(([name, { x, y, a }]) => {
          const pub = a.exposure === "public";
          const stroke = a.quarantined ? "#FF4560" : pub ? "#FFB84D" : "#8D9AAA";
          return (
            <g key={name} transform={`translate(${x - 70},${y - 20})`} opacity={dim(name)} tabIndex={0} role="button" aria-label={`${name}, ${a.asset_type}, ${a.exposure}`}
              onMouseEnter={() => setHover(name)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(name)} onBlur={() => setHover(null)}
              onClick={() => onSelect(a.id)} onKeyDown={(k) => k.key === "Enter" && onSelect(a.id)} className="cursor-pointer outline-none">
              <path d="M8 0H140V32L132 40H0V8Z" fill={selected === a.id ? "rgba(0,229,255,.14)" : "#10182A"} stroke={selected === a.id ? "#00E5FF" : stroke} strokeWidth="1" />
              <text x="10" y="17" fontSize="11" fill="#EAF4FF" fontFamily="monospace">{name.length > 19 ? name.slice(0, 18) + "…" : name}</text>
              <text x="10" y="31" fontSize="8" fill="#8D9AAA" fontFamily="monospace" letterSpacing="1">{a.asset_type.replace("_", " ").toUpperCase()}</text>
              {pub && <circle cx="130" cy="9" r="3" fill="#FFB84D" />}
              {a.quarantined && <rect x="124" y="24" width="8" height="8" fill="#FF4560" />}
            </g>);
        })}
      </svg>
    </div>
  );
}
