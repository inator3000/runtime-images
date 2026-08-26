# inator3000 runtime images

Shared, digest-pinned Python images for the inator3000 fleet:

- `python-runtime`: patched CPython, CA roots, standard environment and UID/GID
  `10001`, without `pip`, `uv`, compilers or build tooling.
- `python-builder`: the same patched CPython ABI plus an exact `uv` version.

Both targets also install and verify the exact Debian security build of
`libssl3t64`, `openssl`, and `openssl-provider-legacy` declared in
`versions.json`. The shared stage upgrades all three packages atomically, so
the runtime and builder retain identical OpenSSL userspace.

`versions.json` is the single release manifest. A release is published only from
the matching immutable tag (`python-<python-version>-r<revision>`). Consumers
must authenticate to the private registry and pin the registry digest, never
the mutable tag. Publication is serialized and can resume only when an existing
tag resolves to the exact image that passed the same commit's gates.

The base OpenVEX and source-hash evidence describe CPython remediation. Final
application images are still scanned independently by `ci-kit`; application
dependencies and app-specific exceptions do not belong here.

Both targets carry digest-bound BuildKit provenance and SBOM attestations. The
runtime also embeds read-only backport evidence, removes `pip`/`ensurepip`, and
defaults to UID/GID `10001`. The builder installs only the exact `uv` wheel
allowed by the manifest's SHA-256.

The runtime OpenVEX is also published as a Cosign-signed, digest-bound in-toto
attestation. Gitea does not expose OCI referrers, so the exact-pinned Cosign
client uses the classic `sha256-<digest>.att` attachment with public
Rekor/signing services explicitly disabled. `ci-kit` owns the trust anchor and
validates the signature, exact subject digest, OpenVEX predicate, embedded
evidence, and effective patched files before using the VEX in a final-image
scan.
