#!/usr/bin/env bash
set -euo pipefail

action_dir="${GITHUB_ACTION_PATH:?GITHUB_ACTION_PATH is required}"
workspace="${GITHUB_WORKSPACE:-$PWD}"

resolve_path() {
    local value=$1
    if [[ -z $value ]]; then
        return 0
    fi
    if [[ $value == /* ]]; then
        printf '%s\n' "$value"
    else
        printf '%s\n' "$workspace/$value"
    fi
}

run_pnpm() {
    if command -v pnpm >/dev/null 2>&1; then
        pnpm "$@"
    elif command -v corepack >/dev/null 2>&1; then
        corepack pnpm "$@"
    else
        npx --yes pnpm@10.30.1 "$@"
    fi
}

if [[ ${INPUT_SKIP_BUILD:-false} != "true" || ! -f "$action_dir/dist/cli.js" ]]; then
    (
        cd -- "$action_dir"
        run_pnpm install --frozen-lockfile --ignore-scripts
        run_pnpm build
    )
fi

if [[ ! -f "$action_dir/dist/cli.js" ]]; then
    echo "Airlock CLI not found at $action_dir/dist/cli.js" >&2
    exit 2
fi

input_path=${INPUT_PATH:-.}
if [[ $input_path == /* ]]; then
    target=$input_path
else
    target="$workspace/$input_path"
fi

sarif_value=${INPUT_SARIF_FILE:-airlock.sarif}
if [[ $sarif_value == /* ]]; then
    sarif_path=$sarif_value
else
    sarif_path="$workspace/$sarif_value"
fi
mkdir -p -- "$(dirname -- "$sarif_path")"

args=("$action_dir/dist/cli.js" scan repo "$target" --format sarif --fail-on "${INPUT_FAIL_ON:-high}")

if [[ -n ${INPUT_CONFIG:-} ]]; then
    args+=(--config "$(resolve_path "$INPUT_CONFIG")")
fi
if [[ -n ${INPUT_BASELINE:-} ]]; then
    args+=(--baseline "$(resolve_path "$INPUT_BASELINE")")
fi
if [[ -n ${INPUT_DIFF:-} ]]; then
    args+=(--diff "$INPUT_DIFF")
fi
if [[ -n ${INPUT_RULES:-} ]]; then
    while IFS= read -r rule_path; do
        [[ -n $rule_path ]] || continue
        args+=(--rules "$(resolve_path "$rule_path")")
    done < <(printf '%s\n' "$INPUT_RULES" | tr ',' '\n')
fi

set +e
node "${args[@]}" > "$sarif_path"
code=$?
set -e

{
    printf 'sarif-file=%s\n' "$sarif_path"
    printf 'exit-code=%s\n' "$code"
} >> "${GITHUB_OUTPUT:-/dev/null}"

if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    {
        echo "### Airlock scan"
        echo
        echo "- SARIF file: \`$sarif_path\`"
        echo "- Exit code: \`$code\` (threshold: \`${INPUT_FAIL_ON:-high}\`)"
    } >> "$GITHUB_STEP_SUMMARY"
fi

exit "$code"
