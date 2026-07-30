# inator3000 runtime images

Shared, digest-pinned Python images for the inator3000 fleet:

- `python-runtime`: patched CPython, CA roots, standard environment and UID/GID
  `10001`, without `pip`, `uv`, compilers or build tooling.
- `python-builder`: the same patched CPython ABI plus an exact `uv` version.

`versions.json` is the single release manifest. A release is published only from
the matching immutable tag (`python-<python-version>-r<revision>`). Consumers
must pin the registry digest, never the mutable tag.

The base OpenVEX and source-hash evidence describe CPython remediation. Final
application images are still scanned independently by `ci-kit`; application
dependencies and app-specific exceptions do not belong here.
