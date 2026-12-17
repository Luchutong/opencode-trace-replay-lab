# Workspace Gateway Architecture

`workspacedesk-gateway` organizes workspace operations into shared domain services and two HTTP JSON handler layers:

- `src/authz.js`: Role definitions (`viewer`, `member`, `admin`, `owner`) and workspace membership/admin predicate helpers.
- `src/store.js`: In-memory workspace, project, and membership registry with audit trail records.
- `src/session.js`: HMAC-signed bearer token parsing using constant-time digest comparison.
- `src/httpUtil.js`: Bounded JSON object body parsing and response formatting helpers.
- `src/web/transfer.js`: Browser-facing project ownership transfer handler.
- `src/api/transfer.js`: REST JSON project ownership transfer handler.
- `src/server.js`: Route dispatcher wiring session resolution, web handlers, and API handlers.
