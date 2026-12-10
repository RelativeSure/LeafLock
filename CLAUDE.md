# CLAUDE.md

@AGENTS.md

## Claude Code notes

- Follow `AGENTS.md`. When you learn something durable about the repo (a command, a pitfall, a rule), add it there, not here.
- Before calling work done, run the checks under "Verifying changes" and quote the real output. Say plainly what you could not verify.
- Local Node may be newer than CI. Run frontend checks with the CI version (Node 26) when results differ, e.g. in a `node:26-alpine` container against a read-only copy of `frontend/`.
- Never touch `~/.kube` or switch kube contexts. Local clusters get their own `--kubeconfig` file and are deleted afterwards.
- Keep scripts to a minimum: prefer Makefile targets and direct tool commands over new wrapper scripts in `scripts/`.
- Don't commit unless asked. Branch off `master` first, and never bypass the gitleaks hook; reword false positives instead.
