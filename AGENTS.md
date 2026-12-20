# platform

At the start of each assignment, read `agents/repos/platform.md` from `sphr2k/architecture`. Resolve main once and reuse that commit for all linked guides. Resolve relative links from the guide's directory.

```sh
REV=$(git ls-remote --exit-code https://github.com/sphr2k/architecture.git refs/heads/main | cut -f1)
test -n "$REV" && curl -fsSL "https://raw.githubusercontent.com/sphr2k/architecture/$REV/agents/repos/platform.md"
```

Offline, use a trusted architecture clone. If unresolved, set `REV` to its last fetched `origin/main`. Read with `git -C "$ARCHITECTURE_DIR" show "${REV}:agents/repos/platform.md"` and report the cached revision. If unavailable, report the missing guide before making changes.
