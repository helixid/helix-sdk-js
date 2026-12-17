---
'@helixid/cli': minor
---

`helix connect github --with pulls,issues,checks,workflows`: asks for more than the code in the same repository (`issues:read` for read-only issues). Names are case-insensitive and repeats are dropped. `workflows` needs `--access write`, `issues` and `issues:read` can't go together, and anything not in the list is refused before anything is sent. When the person's current connection doesn't cover everything asked, it prints "Your current connection does not cover: …; approve the new link (it replaces the old connection)". The check after connecting is still one GitHub call with a read-only token, and the token is never printed.
