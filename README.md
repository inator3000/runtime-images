# inator3000 runtime images

Shared, digest-pinned Python and Node images for the inator3000 fleet:

- `python-runtime`: patched CPython, CA roots, standard environment and UID/GID
  `10001`, without `pip`, `uv`, compilers or build tooling.
- `python-builder`: the same patched CPython ABI plus an exact `uv` version.
- `node-builder`: Node 22.23.2 with checksum-pinned npm 12.0.2 and exact
  security overrides for every frontend and Node dependency build.
- `node-runtime`: Node 22.23.2, CA roots and UID/GID `10001`, with npm, npx,
  Corepack and Yarn removed.
- `python-node-runtime`: the Python r2 runtime plus the exact Node binary. This
  is the final-image base for Steaminator, whose Python service invokes its
  Steam helper scripts as child processes.

Both Python targets also install and verify the exact Debian security build of
`libssl3t64`, `openssl`, and `openssl-provider-legacy` declared in
`versions.json`. The shared stage upgrades all three packages atomically, so
the runtime and builder retain identical OpenSSL userspace.

`versions.json` is the single release manifest. A release is published only from
the matching immutable tag: `python-<python-version>-r<revision>` for Python or
`node-<node-version>-r<revision>` for Node. Consumers must authenticate to the
private registry and pin the registry digest, never a tag alone. Publication is
serialized and can resume only when an existing tag resolves to the exact image
that passed the same commit's gates.

The base OpenVEX and source-hash evidence describe CPython remediation. Final
application images are still scanned independently by `ci-kit`; application
dependencies and app-specific exceptions do not belong here.

Every published target carries digest-bound BuildKit provenance and an SBOM.
The Python runtime also embeds read-only backport evidence, removes
`pip`/`ensurepip`, and defaults to UID/GID `10001`. The Python builder installs
only the exact `uv` wheel allowed by the manifest's SHA-256.

The Node targets use the fleet's existing multi-architecture upstream pin,
`node:22.23.2-slim@sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5`.
The embedded Node OpenSSL version is checked as exactly `3.5.7` at build and
runtime verification. The upstream slim image has no system CA bundle, so the
Node targets copy the exact hashed bundle from the manifest's digest-pinned
Python source image without installing apt OpenSSL packages. Every Node target
is built with maximum provenance and an SBOM, then scanned using the same
blocking fixable High/Critical policy as the Python targets.

The upstream image's npm 10.9.8 is verified before the stages diverge. Only the
builder replaces it: npm 12.0.2, `tar` 7.5.21, `ip-address` 10.3.1, and
`brace-expansion` 5.0.9 are downloaded from exact registry URLs with
Dockerfile-level SHA-256 checksums.
The manifest and embedded security evidence bind all artifact hashes, while the
build and post-build verifier reject any stale copy of those packages anywhere
in npm's bundled dependency tree. Runtime and hybrid targets still remove or
omit every package manager and do not fetch these builder-only artifacts.

The first Node release publishes these immutable tags; the release summary
provides the digest that must be appended to each consumer reference:

- `gitea.misaka.ai/inator3000/node-builder:22.23.2-npm12.0.2-r1@sha256:<digest>`
- `gitea.misaka.ai/inator3000/node-runtime:22.23.2-r1@sha256:<digest>`
- `gitea.misaka.ai/inator3000/python-node-runtime:python3.14.6-r2-node22.23.2-r1@sha256:<digest>`

All ten frontend build stages consume `node-builder`. Steaminator additionally
uses `node-builder` to lock its helper dependencies and
`python-node-runtime` for the final service image. This removes both apt-based
Node/npm installation paths without splitting the existing Python/Node process
boundary prematurely. `node-runtime` is available for a standalone worker but
must not be substituted for the hybrid image while the helpers remain Python
subprocesses.

The runtime OpenVEX is also published as a Cosign-signed, digest-bound in-toto
attestation. Gitea does not expose OCI referrers, so the exact-pinned Cosign
client uses the classic `sha256-<digest>.att` attachment with public
Rekor/signing services explicitly disabled. `ci-kit` owns the trust anchor and
validates the signature, exact subject digest, OpenVEX predicate, embedded
evidence, and effective patched files before using the VEX in a final-image
scan.
