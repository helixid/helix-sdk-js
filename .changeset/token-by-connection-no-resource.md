---
'@helixid/sdk-js': patch
---

`kyaos.connections`: `getToken({ connection: id })` no longer needs `resource`. Left out, none is sent and Helix uses the resource of the connection's connector. This needs a Helix server that defaults it. The `{ connector, userRef }` form still fills `resource` from `CONNECTOR_RESOURCES`. The README has a new "Connect GitHub" section.
