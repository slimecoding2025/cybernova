# Deploying CYBERNOVA online (Render + Supabase)

**Why not Vercel for the backend?** Vercel runs short-lived serverless functions. CYBERNOVA workflows run for up to several minutes in a background task inside the API process, so they would be killed. Use a container host (Render, Railway, Fly.io). The built React UI is served by the same container, so cookies and CSRF stay same-origin. (You can host only the UI on Vercel, but cross-site cookies would then need extra configuration — not recommended.)

## 1. Supabase (database)
1. Create a project at supabase.com. Save the database password.
2. *Project Settings → Database → Connection string*. Choose **Session pooler** (port 5432, IPv4 compatible; Render cannot reach the IPv6-only direct host).
3. Copy it and put your password in. URL-encode special characters (`@` → `%40`, `#` → `%23`). Append `?sslmode=require`:
   `postgresql://postgres.<ref>:<PASSWORD>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=require`
   CYBERNOVA rewrites `postgres://` and `postgresql://` to the psycopg driver automatically.
4. Tables are created by the app's Alembic migration on first start. Nothing to run in Supabase.
5. Keep Supabase's own Row Level Security out of the way: CYBERNOVA connects as the database owner and enforces access in its API. Do not expose these tables through Supabase's public API.

## 2. Render (app)
1. Push the repo to GitHub (already done).
2. Render → *New → Blueprint* → pick the repo. It reads `render.yaml`.
3. Fill the prompted variables:
   - `DATABASE_URL` — the Supabase string above
   - `CORS_ORIGINS` — `https://<your-service>.onrender.com` (set after the first deploy shows the URL, then redeploy)
   - `BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD` — 12+ chars, upper, lower, digit
   - `OPENROUTER_API_KEY` — from openrouter.ai/keys
4. Deploy. Open the URL, sign in, go to **Model & Usage → Test connection**.

Notes: the free Render plan sleeps after ~15 min idle (first request is slow) and a workflow running while it sleeps is lost. Use a paid instance for real use. In production the app refuses to start without HTTPS cookies, a 32+ char `SECRET_KEY`, and a non-SQLite database. Change the bootstrap password after first login and remove it from the environment.

## 3. Making models work for real
1. Create an OpenRouter account, add a few dollars of credit, create a key. Set `OPENROUTER_API_KEY`.
2. The `:free` models are rate-limited and often return invalid JSON. Use a paid model with reliable JSON output, e.g. `openai/gpt-4o-mini` or `anthropic/claude-3.5-haiku` (check current ids and prices on openrouter.ai/models).
3. In **Model & Usage**, type the model id, press **Test connection**, and when it says *Works*, press **Use for all agents**. Existing agent configs keep the model they were created with, so this step (or editing each agent) is needed after changing the default.
4. Run a workflow. Agent status should be `succeeded`, not `degraded`, and *Model & Usage* shows tokens and cost.
5. Output quality still depends on the uploaded data: with no inventory, scans or log events there is nothing for the agents to analyse.
