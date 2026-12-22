# BlueFalcon UI (`b-ui`) — Workspace Rules

This workspace is the single unified Git repository for **BlueFalcon UI** (`bluefalcon2270/b-ui`).

## Required Reading (Before Making Any Change)
1. **Global BlueFalcon Project Rules:** Read and strictly apply all 12 rules in:
   `d:\Dev\Github\BlueFalcon\00- Project Rules\AGENTS.md`
2. **Project Context & Locked Preferences:** Read:
   `d:\Dev\Github\BlueFalcon\01- B-UI\CONTEXT.md`

## Quick Reminders
- **Rule 1 (Plan & Approve):** Present a clear plan and wait for explicit `Approve` before editing, renaming, or pushing.
- **Language:** Always respond in **English** unless the user explicitly asks for Persian in that message.
- **Modular Engines:** Keep Core Panel logic in `app/` and each independent server/VPN engine cleanly isolated under `engines/<engine>/`.
- **Rule 10 (Git Identity & Push):** Set `--local` identity (`BlueFalcon` / `BlueFalcon2270@gmail.com`, `credential.useHttpPath true`), enforce pure LF (no BOM), keep `+x` on all `.sh` files, and push with `-c http.sslBackend=openssl`.
- **Rule 12:** Always put required user actions or decisions in a final **"Action / Decision Needed From You"** section at the very end of the reply.
