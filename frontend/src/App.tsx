import { AnimatePresence, motion } from "framer-motion";
import { Activity, Bug, ClipboardCheck, Cloud, Cpu, FlaskConical, Gauge, LogOut, Radar, Settings as Cog, Swords } from "lucide-react";
import { Suspense, lazy, useCallback, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import BootSequence from "./components/BootSequence";
import { Logo } from "./components/Logo";
import { Loading, StateGlyph } from "./components/ui";
import { useAuth } from "./lib/auth";
import { useAgents, useOverview } from "./lib/queries";
import Login from "./pages/Login";

const CommandCenter = lazy(() => import("./pages/CommandCenter"));
const AgentIntelligence = lazy(() => import("./pages/AgentIntelligence"));
const CloudObservatory = lazy(() => import("./pages/CloudObservatory"));
const ThreatIntelligence = lazy(() => import("./pages/ThreatIntelligence"));
const VulnerabilityCenter = lazy(() => import("./pages/VulnerabilityCenter"));
const InvestigationLab = lazy(() => import("./pages/InvestigationLab"));
const ComplianceCenter = lazy(() => import("./pages/ComplianceCenter"));
const ResponseCenter = lazy(() => import("./pages/ResponseCenter"));
const ModelUsageCenter = lazy(() => import("./pages/ModelUsageCenter"));
const SystemSettings = lazy(() => import("./pages/SystemSettings"));

export const NAV = [
  { to: "/", label: "Command Center", icon: Gauge, end: true },
  { to: "/agents", label: "Agent Intelligence", icon: Cpu },
  { to: "/observatory", label: "Cloud Observatory", icon: Cloud },
  { to: "/threats", label: "Threat Intelligence", icon: Radar },
  { to: "/vulnerabilities", label: "Vulnerability Center", icon: Bug },
  { to: "/investigations", label: "Investigation Lab", icon: FlaskConical },
  { to: "/compliance", label: "Compliance Center", icon: ClipboardCheck },
  { to: "/response", label: "Response Center", icon: Swords },
  { to: "/usage", label: "Model & Usage", icon: Activity },
  { to: "/settings", label: "System Settings", icon: Cog },
];

function Shell() {
  const { user, logout } = useAuth();
  const loc = useLocation();
  const agents = useAgents();
  const overview = useOverview();
  const [booted, setBooted] = useState(() => sessionStorage.getItem("cybernova.boot") === "1");
  const done = useCallback(() => { sessionStorage.setItem("cybernova.boot", "1"); setBooted(true); }, []);
  const busy = agents.data?.filter((a) => a.state === "processing").length ?? 0;
  const pending = overview.data?.pending_approvals ?? 0;
  const showBoot = !booted && agents.data && overview.data;
  return (
    <div className="flex h-full">
      <AnimatePresence>{showBoot && <BootSequence key="boot" agents={agents.data!} demo={overview.data!.provenance.has_demo} onDone={done} />}</AnimatePresence>
      <nav aria-label="Primary" className="flex w-14 shrink-0 flex-col border-r border-line bg-obsidian/90 lg:w-60">
        <div className="flex h-14 items-center gap-3 border-b border-line px-3.5"><Logo /><span className="hidden font-display text-sm tracking-[0.3em] lg:block">CYBERNOVA</span></div>
        <ul className="flex-1 space-y-px overflow-y-auto py-2">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <li key={to}>
              <NavLink to={to} end={end} title={label} className={({ isActive }) => `group relative flex items-center gap-3 px-4 py-2.5 text-[13px] transition-colors ${isActive ? "bg-cyan/[0.07] text-cyan" : "text-silver hover:bg-white/[0.03] hover:text-ice"}`}>
                {({ isActive }) => (<>
                  {isActive && <motion.span layoutId="rail" className="absolute inset-y-1 left-0 w-0.5 bg-cyan" />}
                  <Icon className="h-4 w-4 shrink-0" aria-hidden /><span className="hidden lg:block">{label}</span>
                  {to === "/response" && pending > 0 && <span className="num ml-auto hidden bg-violet/20 px-1.5 text-[10px] text-violet lg:block">{pending}</span>}
                </>)}
              </NavLink>
            </li>
          ))}
        </ul>
        <div className="border-t border-line p-3 text-xs">
          <div className="hidden truncate lg:block">{user?.display_name || user?.email}</div>
          <div className="label hidden lg:block">{user?.role}</div>
          <button onClick={logout} className="mt-2 flex items-center gap-2 text-silver hover:text-crit" aria-label="Sign out"><LogOut className="h-4 w-4" /><span className="hidden lg:inline">Sign out</span></button>
        </div>
      </nav>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-line px-5">
          <div className="flex items-center gap-4">
            <span className="label hidden sm:inline">Grid</span>
            <div className="flex items-center gap-1.5" aria-label="Agent status strip">{agents.data?.map((a) => <span key={a.key} title={`${a.name}: ${a.state}`}><StateGlyph state={a.state} size={7} /></span>)}</div>
            {busy > 0 && <span className="label text-cyan">{busy} active</span>}
          </div>
          <div className="flex items-center gap-3">
            {overview.data?.provenance.has_demo && <span className="border border-violet/50 bg-violet/10 px-2 py-1 font-mono text-[10px] uppercase tracking-widest text-violet" title="Synthetic data is loaded. It is labelled wherever it appears.">Demo data loaded</span>}
            {!overview.data?.provenance.has_demo && overview.data && !overview.data.provenance.has_verified && <span className="label text-amber">No data ingested</span>}
          </div>
        </header>
        <main id="main" className="min-h-0 flex-1 overflow-y-auto p-5 lg:p-7">
          <AnimatePresence mode="wait">
            <motion.div key={loc.pathname} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.22 }}>
              <Suspense fallback={<Loading label="Loading module" />}>
                <Routes location={loc}>
                  <Route path="/" element={<CommandCenter />} />
                  <Route path="/agents" element={<AgentIntelligence />} />
                  <Route path="/observatory" element={<CloudObservatory />} />
                  <Route path="/threats" element={<ThreatIntelligence />} />
                  <Route path="/vulnerabilities" element={<VulnerabilityCenter />} />
                  <Route path="/investigations" element={<InvestigationLab />} />
                  <Route path="/compliance" element={<ComplianceCenter />} />
                  <Route path="/response" element={<ResponseCenter />} />
                  <Route path="/usage" element={<ModelUsageCenter />} />
                  <Route path="/settings" element={<SystemSettings />} />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </Suspense>
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const { user, loading } = useAuth();
  if (loading) return <div className="flex h-full items-center justify-center"><Loading label="Verifying session" /></div>;
  if (!user) return <Login />;
  return <Shell />;
}
