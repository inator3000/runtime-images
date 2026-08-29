#!/usr/bin/env bash
set -euo pipefail

repository="${1:?release source directory is required}"
expected_revision="${2:?expected source revision is required}"
hermetic_home="${3:?hermetic Git home is required}"

[[ "${expected_revision}" =~ ^[0-9a-f]{40}$ ]] || {
  echo "expected release source revision is invalid" >&2
  exit 1
}
if [ -L "${repository}" ] || [ ! -d "${repository}" ]; then
  echo "release source must be a real directory" >&2
  exit 1
fi
if [ -L "${hermetic_home}" ] || [ ! -d "${hermetic_home}" ]; then
  echo "hermetic Git home must be a real directory" >&2
  exit 1
fi

script_root="$(cd -- "$(dirname -- "$0")" && pwd -P)"
git_safe() {
  GIT_HERMETIC_HOME="${hermetic_home}" \
    "${script_root}/hermetic_git.sh" "$@"
}

actual_revision="$(git_safe -C "${repository}" rev-parse --verify HEAD^{commit})"
if [ "${actual_revision}" != "${expected_revision}" ]; then
  echo "release source HEAD does not match the requested revision" >&2
  exit 1
fi
git_safe -C "${repository}" diff --quiet --no-ext-diff --ignore-submodules=none HEAD --
git_safe -C "${repository}" diff --cached --quiet --no-ext-diff --ignore-submodules=none HEAD --
if [ -n "$(git_safe -C "${repository}" status --porcelain=v1 --untracked-files=all --ignore-submodules=none)" ]; then
  echo "release source has tracked, staged, untracked, or submodule changes" >&2
  exit 1
fi
