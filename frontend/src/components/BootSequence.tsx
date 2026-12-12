import { AnimatePresence, motion } from "framer-motion";
import { useEffect, useState } from "react";
import { usePrefersReducedMotion } from "../hooks/useMotion";
import type { Agent } from "../lib/api";
import { STATE_COLOR } from "../lib/tokens";
import { Logo } from "./Logo";

/** Cinematic command-center opening. Driven by real agent data; skippable; disabled under reduced motion. */
export default function BootSequence({ agents, demo, onDone }: { agents: Agent[]; demo: boolean; onDone: () => void }) {
  const reduced = usePrefersReducedMotion();
  const [step, setStep] = useState(0);
  const lines = [
    "ESTABLISHING SECURE SESSION",
    "LOADING COSMIC DEFENSE GRID",
    `BRINGING ${agents.length} AGENTS ONLINE`,
    demo ? "NOTICE: DEMONSTRATION DATA PRESENT — LABELLED IN ALL VIEWS" : "VERIFIED DATA SOURCES ONLY",
    "COMMAND CENTER READY",
  ];
  useEffect(() => {
    if (reduced) { onDone(); return; }
    const id = setInterval(() => setStep((s) => s + 1), 520);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onDone();
    window.addEventListener("keydown", esc);
    return () => { clearInterval(id); window.removeEventListener("keydown", esc); };
  }, [reduced, onDone]);
  useEffect(() => { if (step > lines.length + 1) onDone(); }, [step, lines.length, onDone]);
  return (
    <motion.div className="fixed inset-0 z-50 flex cursor-pointer flex-col items-center justify-center bg-obsidian" onClick={onDone}
      initial={{ opacity: 1 }} exit={{ opacity: 0, filter: "blur(6px)" }} transition={{ duration: 0.6 }} role="dialog" aria-label="Starting CYBERNOVA">
      <div className="grid-bg absolute inset-0 opacity-40" />
      <motion.div initial={{ scale: 0.7, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ duration: 0.8 }} className="relative"><Logo size={72} /></motion.div>
      <motion.h1 initial={{ opacity: 0, letterSpacing: "0.1em" }} animate={{ opacity: 1, letterSpacing: "0.55em" }} transition={{ duration: 1.2 }} className="relative mt-6 font-display text-3xl font-light">CYBERNOVA</motion.h1>
      <div className="relative mt-8 w-[min(92vw,480px)] space-y-1.5 font-mono text-[11px] tracking-widest text-silver" aria-live="polite">
        <AnimatePresence>
          {lines.slice(0, step).map((l, i) => (
            <motion.div key={l} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} className="flex items-center gap-3">
              <span className="num text-cyan">{String(i + 1).padStart(2, "0")}</span><span className={i === 3 && demo ? "text-violet" : ""}>{l}</span>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
      <div className="relative mt-8 flex gap-2" aria-hidden>
        {[...agents].sort((a, b) => a.number - b.number).map((a, i) => (
          <motion.span key={a.key} initial={{ scaleY: 0.2, opacity: 0.2 }} animate={{ scaleY: step > 2 ? 1 : 0.2, opacity: step > 2 ? 1 : 0.2 }} transition={{ delay: i * 0.08 }}
            className="h-6 w-1.5 origin-bottom" style={{ background: STATE_COLOR[a.state] }} />
        ))}
      </div>
      <div className="label relative mt-10 opacity-60">Click or press Esc to skip</div>
    </motion.div>
  );
}
