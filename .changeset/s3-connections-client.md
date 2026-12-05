---
"@helixid/sdk-js": minor
---

S3 flow 1: `kyaos.connections` lets an agent link its user's upstream account (GitHub first) through Helix and get that user's upstream token by RFC 8693 token exchange (`connect`, `status`, `waitUntilActive`, `getToken`, `revoke`). Every call is a request the agent signs with its DID key. Each active connection carries the grant VC the user's consent produced (`connection.grant`); `getToken(..., { grant })` names it.
