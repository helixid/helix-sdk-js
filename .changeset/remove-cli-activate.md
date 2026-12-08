---
"@helixid/cli": minor
---

Breaking: removed the `helix activate` command. An own-hosted agent is still activated once its `did.json` and `card.json` resolve from the owner's domain: `helix init` checks right after enrolling (skip with `--no-activate`), and Helix re-checks in the background. To check at once, open the agent in the console and choose "Check now", or call `activateAgent()` from `@helixid/sdk-js` (the same check, through `POST /v1/agents/:did/activate`). `helix init` now points at the console's "Check now" instead of `helix activate`.
