# Architecture
See the diagram in the README. Key points:
- `app/agents`: BaseAgent template method (gather → deterministic analysis → optional LLM → validate/merge).
- `app/analysis`: pure-Python deterministic cores (scoring, detections, compliance, correlation, remediation specs).
- `app/orchestration`: COMMANDER classification/plans and the asyncio DAG `WorkflowEngine`.
- `app/providers`: `LLMProvider` protocol, OpenRouter client (retry/backoff), mock provider for tests.
- `app/services/llm.py`: gateway that records usage, validates structured output, enforces budgets.
- Provenance (`demo` vs `scan`) is carried on records and surfaced in reports and UI.
