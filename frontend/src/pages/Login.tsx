import { motion } from "framer-motion";
import { Lock } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Logo } from "../components/Logo";
import { ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";

export default function Login() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null); setBusy(true);
    try { await login(email.trim(), password); }
    catch (x) { setErr(x instanceof ApiError ? x.message : "Sign-in failed"); }
    finally { setBusy(false); }
  };
  return (
    <main className="grid-bg relative flex min-h-full items-center justify-center p-6">
      <motion.form onSubmit={submit} initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} className="hud w-full max-w-sm p-7" aria-label="Sign in">
        <div className="flex items-center gap-3"><Logo size={34} /><div><div className="font-display text-xl tracking-[0.18em]">CYBERNOVA</div><div className="label">Security operations console</div></div></div>
        <div className="mt-7 space-y-4">
          <label className="block"><span className="label">Operator email</span>
            <input className="field mt-1.5" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
          <label className="block"><span className="label">Passphrase</span>
            <input className="field mt-1.5" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        </div>
        {err && <p role="alert" className="mt-4 border border-crit/40 bg-crit/5 px-3 py-2 text-sm text-crit">{err}</p>}
        <button className="btn mt-6 w-full justify-center" disabled={busy}><Lock className="h-3.5 w-3.5" />{busy ? "Authenticating" : "Authenticate"}</button>
        <p className="mt-5 text-[11px] leading-relaxed text-silver">Authorised security operations only. Sessions are server-side, actions are audited, and analysis is limited to registered environments.</p>
      </motion.form>
    </main>
  );
}
