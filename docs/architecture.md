# ThreatLens architecture decisions

## Trust boundaries
1. Uploaded data is untrusted. Restrict size, parse strict schema, reject malformed records.
2. Original upload bytes are hashed; current MVP stores normalized events, not original bytes. To independently verify integrity later, preserve immutable source bytes in access-controlled object storage and compare hashes.
3. Rules are deterministic and auditable. Inference is labeled as a hypothesis; `inconclusive` is the default.
4. No external LLM requests or agent tool calls are implemented yet. Future tool calling must be read-only, allowlisted, rate-limited, budgeted, and require explicit consent after redaction preview.
5. SQLite is development-only; migrate to PostgreSQL with RBAC and authenticated users before any shared deployment.

## Future folders
backend/app/agents/{investigator,validator,contradiction_checker,tools}.py
backend/app/services/{privacy,integrity,replay,reporting,case_management}.py
backend/app/routes/{auth,logs,incidents,evidence,agents,replay,reports,settings}.py
backend/app/models/{event,incident,evidence,audit}.py
backend/app/evaluation/{scenarios,metrics}.py
frontend/src/components/{layout,charts,logs,investigations,evidence,agent,replay,reports,settings}/
frontend/src/pages/{Overview,LogExplorer,Investigation,Evidence,AgentActivity,ReplayLab,Cases,Reports,Settings}.tsx
infra/{docker-compose.yml,Dockerfile.backend,Dockerfile.frontend}

## Acceptance gates
- Every evidence claim points to an existing event ID.
- Contradictory and missing evidence are explicit.
- Imported file fingerprint can be independently recomputed from preserved original bytes (future).
- All external LLM requests pass through a redaction and explicit-consent gate (future).
- Replay is deterministic from recorded steps and scenario version.
- Evaluate against at least 100 labeled synthetic scenarios (future).
