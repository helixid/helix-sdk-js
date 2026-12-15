---
'@helixid/cli': minor
---

New `helix connect github --repo acme/api --access read --app-user-id u_42`: checks a GitHub connection end to end as the agent (`HELIX_AGENT_DID` with `HELIX_API_KEY`, or `HELIX_SIGNING_KEY`). It prints the consent link or "already connected", waits for the user, gets a token and makes one harmless GitHub call, then prints success or Helix's exact refusal with its fix link. It never prints the token. Also `helix connections list` and `helix connections disconnect`. Moves to zod 4 (4.6.6 or newer); nothing the CLI exports changes.

`helix connect` checks with a read-only token, also for `--access write` (its one GET needs no more), and refuses a `--timeout` that is not a whole number of seconds above 0 (`abc` used to mean "never time out"). A signing failure is printed as the SDK's message, not as "Helix refused".
