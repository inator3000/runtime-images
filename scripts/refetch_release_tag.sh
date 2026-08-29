#!/usr/bin/env bash
set -euo pipefail

repository_root="${1:?repository root is required}"
release_ref="${2:?release ref is required}"
release_sha="${3:?release SHA is required}"
audit_name="${4:?audit name is required}"

[ -d "${repository_root}/.git" ] && [ ! -L "${repository_root}" ] || {
  echo "release source repository is invalid" >&2
  exit 1
}
[[ "${release_ref}" =~ ^refs/tags/[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ ]] || {
  echo "release ref is invalid" >&2
  exit 1
}
[[ "${release_sha}" =~ ^[0-9a-f]{40}$ ]] || {
  echo "release SHA is invalid" >&2
  exit 1
}
[[ "${audit_name}" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || {
  echo "release audit name is invalid" >&2
  exit 1
}
test -n "${SOURCE_USER:-}" && test -n "${SOURCE_PASSWORD:-}" || {
  echo "source credentials are required" >&2
  exit 1
}
case "${SOURCE_USER}${SOURCE_PASSWORD}" in
  *$'\n'*|*$'\r'*)
    echo "source credentials contain an unsupported newline" >&2
    exit 1
    ;;
esac

temporary_root="$(mktemp -d "${RUNNER_TEMP:?}/release-tag-audit.XXXXXX")"
askpass="${temporary_root}/askpass"
audit_repository="${temporary_root}/audit.git"
audit_ref="refs/runtime-release-audit/${audit_name}"
cleanup() {
  rm -rf -- "${temporary_root}"
}
trap cleanup EXIT INT TERM
install -m 700 /dev/null "${askpass}"
cat > "${askpass}" <<'EOF'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' "${GIT_AUTH_USER:?}" ;;
  *) printf '%s\n' "${GIT_AUTH_PASSWORD:?}" ;;
esac
EOF

export GIT_ASKPASS="${askpass}"
export GIT_AUTH_USER="${SOURCE_USER}"
export GIT_AUTH_PASSWORD="${SOURCE_PASSWORD}"
unset SOURCE_USER SOURCE_PASSWORD
GIT_HERMETIC_HOME="${temporary_root}" \
  "$(dirname "$0")/hermetic_git.sh" \
  init --bare "${audit_repository}"
GIT_HERMETIC_HOME="${temporary_root}" \
  "$(dirname "$0")/hermetic_git.sh" \
  -C "${audit_repository}" fetch --force --no-tags \
  https://gitea.misaka.ai/inator3000/runtime-images.git \
  "+${release_ref}:${audit_ref}"
actual="$(
  GIT_HERMETIC_HOME="${temporary_root}" \
    "$(dirname "$0")/hermetic_git.sh" \
    -C "${audit_repository}" rev-parse "${audit_ref}^{commit}"
)"
test "${actual}" = "${release_sha}" || {
  echo "live release tag does not resolve to the event revision" >&2
  exit 1
}
unset GIT_AUTH_USER GIT_AUTH_PASSWORD GIT_ASKPASS
cleanup
trap - EXIT INT TERM
