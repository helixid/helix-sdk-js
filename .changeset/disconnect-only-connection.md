---
'@helixid/sdk-js': minor
---

`kyaos.connections.tools`: `disconnect_connection` no longer needs the service named. With no `connector`, it lists the user's connected accounts: when there is exactly one (one connector and label; a read and a later write grant there count as one), it disconnects it; when there are several, it answers `connector_required` with the list so the model can ask which one; with none, `connection_not_found`.
