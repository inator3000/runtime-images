#!/usr/bin/env bash
set -euo pipefail

hermetic_home="${GIT_HERMETIC_HOME:?GIT_HERMETIC_HOME is required}"
if [ -L "${hermetic_home}" ] || [ ! -d "${hermetic_home}" ]; then
  echo "hermetic Git home must be a real directory" >&2
  exit 1
fi

environment=(
  /usr/bin/env -i
  "HOME=${hermetic_home}"
  "XDG_CONFIG_HOME=${hermetic_home}/.config"
  PATH=/usr/bin:/bin
  LANG=C.UTF-8
  LC_ALL=C.UTF-8
  GIT_ALLOW_PROTOCOL=https
  GIT_ATTR_NOSYSTEM=1
  GIT_CONFIG_COUNT=4
  GIT_CONFIG_GLOBAL=/dev/null
  GIT_CONFIG_KEY_0=core.hooksPath
  GIT_CONFIG_VALUE_0=/dev/null
  GIT_CONFIG_KEY_1=protocol.file.allow
  GIT_CONFIG_VALUE_1=never
  GIT_CONFIG_KEY_2=protocol.ext.allow
  GIT_CONFIG_VALUE_2=never
  GIT_CONFIG_KEY_3=http.followRedirects
  GIT_CONFIG_VALUE_3=false
  GIT_CONFIG_NOSYSTEM=1
  GIT_CONFIG_SYSTEM=/dev/null
  GIT_PROTOCOL_FROM_USER=0
  GIT_TERMINAL_PROMPT=0
)

if [ -n "${GIT_ASKPASS:-}" ]; then
  environment+=(
    "GIT_ASKPASS=${GIT_ASKPASS}"
    GIT_ASKPASS_REQUIRE=force
    "GIT_AUTH_USER=${GIT_AUTH_USER:?GIT_AUTH_USER is required with GIT_ASKPASS}"
    "GIT_AUTH_PASSWORD=${GIT_AUTH_PASSWORD:?GIT_AUTH_PASSWORD is required with GIT_ASKPASS}"
  )
fi

exec "${environment[@]}" /usr/bin/git "$@"
