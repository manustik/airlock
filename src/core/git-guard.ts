/**
 * POSIX shell wrapper mounted as `git` inside the sandbox.
 * Blocks pushes unless explicitly allowed and validates destination remotes
 * against an allowlist, blocking force/mirror/all/tags/delete pushes.
 */
export const GIT_GUARD_SCRIPT = `#!/bin/sh
set -eu
REAL_GIT="\${AIRLOCK_REAL_GIT:-/usr/bin/git}"
ALLOW_PUSH="\${AIRLOCK_ALLOW_PUSH:-0}"
ALLOWED_REMOTES="\${AIRLOCK_ALLOWED_GIT_REMOTES:-}"

is_allowed_url() {
  url="$1"
  [ -n "$ALLOWED_REMOTES" ] || return 1
  [ -n "$url" ] || return 1
  old_ifs="$IFS"
  IFS=','
  for prefix in $ALLOWED_REMOTES; do
    [ -n "$prefix" ] || continue
    case "$url" in
      "$prefix"*) IFS="$old_ifs"; return 0 ;;
    esac
  done
  IFS="$old_ifs"
  return 1
}

cmd="\${1:-}"

if [ "$cmd" = "push" ]; then
  if [ "$ALLOW_PUSH" != "1" ]; then
    printf '%s\\n' "airlock: git push blocked by sandbox policy (allow-push is disabled)" >&2
    exit 126
  fi
  checked=0
  first=1
  for arg in "$@"; do
    if [ "$first" = "1" ]; then first=0; continue; fi
    case "$arg" in
      --force*|-f|--mirror|--all|--tags|--delete|-d|+*)
        printf '%s\\n' "airlock: git push option '$arg' blocked by sandbox policy" >&2
        exit 126
        ;;
      -*)
        continue
        ;;
      http://*|https://*|ssh://*|git://*|git@*)
        checked=1
        if ! is_allowed_url "$arg"; then
          printf '%s\\n' "airlock: push to remote '$arg' blocked by sandbox policy (not in allowlist)" >&2
          exit 126
        fi
        ;;
      *)
        if url="$("$REAL_GIT" remote get-url "$arg" 2>/dev/null)"; then
          checked=1
          if ! is_allowed_url "$url"; then
            printf '%s\\n' "airlock: push to remote '$arg' ($url) blocked by sandbox policy (not in allowlist)" >&2
            exit 126
          fi
        fi
        ;;
    esac
  done
  if [ "$checked" = "0" ]; then
    if url="$("$REAL_GIT" remote get-url origin 2>/dev/null)"; then
      if ! is_allowed_url "$url"; then
        printf '%s\\n' "airlock: push to default remote origin ($url) blocked by sandbox policy (not in allowlist)" >&2
        exit 126
      fi
    fi
  fi
fi

if [ "$cmd" = "remote" ] && [ "\${2:-}" = "add" ]; then
  url="\${4:-}"
  if [ -n "$url" ] && ! is_allowed_url "$url"; then
    printf '%s\\n' "airlock: adding git remote '$url' blocked by sandbox policy (not in allowlist)" >&2
    exit 126
  fi
fi

exec "$REAL_GIT" "$@"
`;
