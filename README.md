# inator3000 runtime images

Shared, digest-pinned Python and Node images for the inator3000 fleet:

- `python-runtime`: upstream CPython, CA roots, standard environment and UID/GID
  `10001`, without `pip`, `uv`, compilers or build tooling. The standard
  library ships precompiled, so a read-only container (and the app
  healthcheck in it) never recompiles it; `verify_stdlib_bytecode.py` checks that.
- `python-builder`: the same CPython ABI plus an exact `uv` version and a
  pinned C toolchain (`gcc`, `gcc-14`, `binutils`, `libc6-dev`, from
  `builderDebianPackages`; `libc6-dev` must equal the base's `libc6`), so a
  dependency that publishes no wheel for this CPython builds from source in the
  build stage. Packages those pins do not fix exactly, such as
  `linux-libc-dev` and the GCC runtime libraries, follow the trixie archive.
  The runtimes never get a compiler.
- `node-builder`: Node 26.13.1 with checksum-pinned npm 12.0.2 and exact
  security overrides for every frontend and Node dependency build.
- `node-runtime`: Node 26.13.1, CA roots and UID/GID `10001`, with npm, npx,
  Corepack and Yarn removed.
- `python-node-runtime`: the Python runtime plus the exact Node binary and the
  shared libraries it links that the Python base lacks (`libatomic1`, from
  `node.hybridDebianPackages`; Node 26 does not start without it). This
  is the final-image base for Steaminator, whose Python service invokes its
  Steam helper scripts as child processes.
- `signer-runtime`: a standalone, policy-bound Ed25519 signer rootfs with exact,
  hash-verified `agent-kit` and cryptographic wheels declared by the manifest.

## Public images

`python-runtime`, `python-builder` and `node-builder` are public on GHCR. Each
release is copied there after its Gitea publication (`ghcr` job of
`.gitea/workflows/publish.yml`; `.gitea/workflows/ghcr-backfill.yml` copies
earlier releases). The copy is byte-for-byte: the same OCI index digest, the
same linux/amd64 image, the same BuildKit attestation manifest (SLSA v1
provenance with `mode=max` and an SPDX SBOM), and any Cosign attachment of that
digest, under the same tag. The other images (`node-runtime`,
`python-node-runtime`, `signer-runtime`) stay on the private registry.

Current releases:

| Image | Reference |
|---|---|
| python-runtime | `ghcr.io/inator3000/python-runtime:3.15.2-r15@sha256:bd0046975af3d1a32c0907a6882040bf3c21c134493f63d53c14dcb5a2585b7b` |
| python-builder | `ghcr.io/inator3000/python-builder:3.15.2-uv0.13.7-r15@sha256:1f9e6291738b1b182c2fd43429644147ebf4f8f4604296c49341956f4ec38569` |
| node-builder | `ghcr.io/inator3000/node-builder:26.13.1-npm12.0.2-r10@sha256:951565a094b3017a00a818fc5b3f2d7dcea6f23d2114c40913e86805dfb6a36b` |

Always pull by digest; a tag is only a name for it. To check what you pulled:

```sh
# The digest is the identity: Docker refuses content that does not hash to it.
docker pull ghcr.io/inator3000/python-runtime@sha256:bd0046975af3d1a32c0907a6882040bf3c21c134493f63d53c14dcb5a2585b7b

# Provenance and SBOM travel inside the index.
docker buildx imagetools inspect \
  ghcr.io/inator3000/python-runtime@sha256:bd0046975af3d1a32c0907a6882040bf3c21c134493f63d53c14dcb5a2585b7b \
  --format '{{ json .Provenance }}'

# A runtime that carries CPython backports also has a Cosign-signed OpenVEX
# attestation; verify it with the key in this repository.
cosign verify-attestation --key security/cosign.pub --type openvex \
  --insecure-ignore-tlog ghcr.io/inator3000/python-runtime@sha256:<digest>
```

The current releases carry no backports (`security/evidence.json` lists
none), so they have no Cosign attestation: their digest, provenance and SBOM are
the evidence. The `org.opencontainers.image.revision` label and the provenance
name the source commit. From the next revision on, the
`org.opencontainers.image.source` label names
`https://github.com/inator3000/runtime-images`.

This repository is MIT licensed (`LICENSE`). The images contain upstream
software under its own licences (CPython, Node.js, npm, uv, Debian packages);
the SBOM of each image lists them.

Both Python targets also install and verify the exact Debian security build of
`libssl3t64`, `openssl`, and `openssl-provider-legacy` declared in
`versions.json`. The shared stage upgrades all three packages atomically, so
the runtime and builder retain identical OpenSSL userspace. The same stage
installs the exact Debian security builds listed under `debianSecurity`
(on the 3.15.2 base `libc6`/`libc-bin` and `zlib1g`; the base already ships
every other Debian 13 security build) over the upstream slim image, verifies every installed version, and records the
`package=version` list in the `ai.misaka.inator.debian.security-upgrades`
label; the hybrid `python-node-runtime` inherits and re-verifies it. The Node
targets do the same for their Debian 13 base with `node.debianSecurity`
(`libc6`/`libc-bin`, `zlib1g`, and the base's own `libssl3t64` and
`openssl-provider-legacy`; Node itself embeds its OpenSSL). A new fixable High/Critical finding in one of
those packages is remediated by bumping its version there and cutting the next
Python and Node revisions. The same holds for the builder's `uv`: it is part of
the builder tag (`3.15.2-uv0.13.7-r15`) and of the security evidence, so a uv
bump is a new Python revision, and because the hybrid `python-node-runtime`
carries that evidence hash, a new Node revision cut from the same commit.

`versions.json` is the single release manifest. A release is authorized only by
the matching protected Git tag: `python-<python-version>-r<revision>` for Python or
`node-<node-version>-r<revision>` for Node. The Python revision counter never
restarts across Python versions (3.14.6 ended at r4, 3.14.8 ran r5–r8, 3.14.10
ran r9–r11, 3.15.2 started at r12): ci-kit names its runtime trains and archived trust policies
after the tag's `-rN`. Consumers accept only `repository@sha256:<digest>`, either
from the Gitea registry (authenticated) or, for the three public bases, from
their byte-identical GHCR copy. OCI tags are discovery metadata, never release
authority. A retry publishes and verifies its
own content-addressed image and evidence; it never substitutes the digest found
through an existing discovery tag.

## CI and release boundary

Pull requests build, verify and scan all five non-signer image targets in the
`images` job on the fleet's `gitea-runner-build` runner, which already runs
every app's pull-request code with docker. A tag push does the same for its own
family only, exactly the images that tag publishes: `python-*` builds and scans
python-runtime and python-builder, `node-*` builds and scans node-runtime,
node-builder and python-node-runtime. An advisory in one family therefore
blocks only that family's release; the other tag on the same commit still
publishes (`tests/test_release_families.py` dry-runs the job per event). That job is deliberately
credential-free: it receives no registry, Cosign, source or authority secret and
cannot publish. Python and Node tag pushes rebuild the relevant candidates in the
separate `publish` job on `gitea-runner-release`. Signer tags build the
standalone signer rootfs on `gitea-runner-release`, using the same registry
credentials already used by the fleet. There is no manual-dispatch publication
workflow.

Gitea 1.27 hardcodes `gitea.ref_protected` to `false` for every event. Both tag
workflows therefore fail closed on a live API reread of the exact tag and the
complete reviewed protection rule (`python-*`, `node-*` or `signer-*`), then
hermetically refetch the tag at the event commit, and only then accept the
event as a protected tag push. The Python and Node workflow repeats both checks
immediately before staged publication and again before immutable promotion.

`RELEASE_AUTHORITY_AUDIT_TOKEN` supplies a separate read-only API credential to
the verifier's `GITEA_RELEASE_AUDIT_TOKEN` process environment and to the
hermetic source and `ci-kit` refetches of both tag workflows. Its token scope
is only `read:repository`, but Gitea requires its account to be an owner or
repository-admin collaborator to list tag-protection rules. It has no package,
push or write scope; registry credentials remain separate.

Temporary release boundary: the `inator-release` controller is not
provisioned yet, so the `publish` job runs on a persistent runner. Up to the r4
Python and r3 Node revisions that was `inator-dev`, a shared host. Since
2026-10-01 it is `gitea-runner-release`, a VM of its own that runs only
protected-tag jobs: `publish`, the GHCR copy after it (`ghcr`) and the signer
release. No pull-request code and no app's build, check or deploy job runs
there. Its runner evidence records `runner=gitea-runner-release` and
`disposable=0` instead of one-shot lifecycle evidence, and the job removes only
the candidate images and release-local state it created. The VM persists
between releases, so it is a smaller boundary, not the one-shot one, and the
label is a convention: the runner is registered for the whole inator3000
organization, so any repository there could name it. The target design is
unchanged: `inator-release` must resolve to a newly booted one-shot VM with an
empty Docker containerd image store, whose controller supplies and
independently validates the `INATOR_RELEASE_*` lifecycle evidence, revokes the
ephemeral runner registration, and destroys the VM and disk after success,
failure, cancellation or timeout. Restoring it means switching the `publish`
job back to `runs-on: inator-release` and reinstating that evidence gate.
For Python and Node releases, the runner evidence and fresh live-authority
receipts are canonicalized into a recoverable `release-evidence`
generic-package artifact. Its exact URI and digest, together with the
runner-evidence digest, are bound into each image's BuildKit provenance.

Every Python and Node image publication boundary requires a push event, a live
tag that still resolves to the event commit, a hermetic exact-tag refetch, and a
live tag-protection inventory identical to
`.gitea/release-tag-protection.json`. The reviewed current inventory is exactly
`python-*`, `node-*` and `signer-*`; each permits user `asuka` and no teams. The
Gitea audit token therefore needs repository-admin access to read tag protection.

Images first publish under a random same-repository staging tag. The workflow
then traverses the raw OCI index, runnable manifest, configuration, runnable
layer media types, attestation manifest and its configuration, plus every
in-toto statement blob; it requires the exact linux/amd64 subject, SPDX
predicate, SLSA v1 BuildKit type, build arguments, pinned base digests and both
release-evidence bindings before optionally creating its discovery name. A
fresh discovery-name create must reread as the exact staged index digest. An
existing discovery name is never resolved as a promotion result: the workflow
keeps the independently verified staged digest as the sole released identity.
Registry tag immutability is useful defense in depth, but it is not part of the
trust contract and cannot block digest-only publication or installation.

The embedded `security/evidence.json` describes CPython remediation: the
exact upstream image and every backported security commit with its original and
patched source hashes. Python 3.14.8 (`python-3.14.8-r5`) carries no backports:
every fix earlier revisions applied to 3.14.6 is part of the 3.14.8 release, so
the evidence lists none and there is no OpenVEX document. A future backport adds
its patch, its evidence entry and a `fixed` OpenVEX statement together, and
restores the signed OpenVEX attestation that revisions up to `python-3.14.6-r4`
published. Final application images are still scanned independently by
`ci-kit`; application dependencies and app-specific exceptions do not belong
here.

## Hermetic signer runtime

`versions.json` is also the only manually edited signer toolchain BOM. The
`signer` object binds the `agent-kit` version and source commit to the exact
immutable registry wheel and SHA-256 hash, together with exact PyPI URLs and
hashes for `cryptography`, `cffi`, and `pycparser`. The image build fetches no
unlisted Python wheels, installs without dependency resolution, and runs the
deterministic signing self-test before producing the image.

The signer is built from this revision's Python base, so it carries the
OpenSSL, Debian security upgrades and CPython of the `python-*` release current
when its own `signer-*` tag was cut, and no later one: a Python release does not
rebuild it. `signer-3.15.2-r16` (version `3.15.2-agent-kit0.9.0-r16`) moves it
to 3.15.2, which CVE-2026-119170 (3.14.10 only) does not affect, with the
`cffi` 2.1.1 cp315 wheel. `signer-3.14.10-r15` moved it to 3.14.10 for
CVE-2026-115557. `signer-3.14.8-r14` was the first signer on
the backport-free 3.14.8 base (the `signer-3.14.8-r13` run stopped before
publishing anything: Grype omits an empty `ignoredMatches`, which the scan
did not accept yet); the earlier `signer-3.14.6-r12` was cut on
2026-09-24 from the `python-3.14.6-r3` contents and lacks every fix since. The
`signer` version string is derived from `python.version`, `signer.agentKit` and
`signer.revision`; bump the revision for every signer release.

Before each signer release, refresh `grype.database` in `versions.json` to the
current `https://grype.anchore.io/databases/v6/latest.json` entry (`built`,
`schemaVersion`, `path`, `checksum`). The scan refuses a database built more
than seven days before it runs.

`ciKit.revision` and the `local-image-scan` pins in `publish.yml` must name the
same ci-kit revision. From ci-kit `d05a4ff` on, `image_scan.sh` runs its Python
through uv at the exact version in ci-kit's `config/python-version`, and the
release runner role is provisioned without uv. The publish job therefore
installs both into its release-local state before the rescan: the uv release
archive pinned by `ciKit.uv` (version and SHA-256 of
`uv-x86_64-unknown-linux-gnu.tar.gz`), then that CPython through
`uv python install`, which checks it against the hashes the pinned uv ships.
The cleanup step removes them with the rest of the release root. Keep
`ciKit.uv` on a uv release that knows ci-kit's Python version.

The final signer target runs as UID/GID `10002` and contains no `pip`, `uv`,
Node, npm, or OpenSSL command-line tool. It embeds a read-only copy of the
manifest under `/usr/share/inator3000/signer-runtime/` so an extracted appliance
can prove its toolchain identity without relying on mutable host packages.
Every release is built twice without a shared build cache. The normalized
rootfs and internal package inventories must be byte-identical. A digest-pinned
Syft image then catalogs the exact `docker save` archive, and a digest-pinned
Grype image scans that SPDX document using the exact downloaded database
archive declared by `versions.json`. The job also proves that the same database
detects a known fixable Critical fixture. The scan applies one immutable
OpenVEX snapshot from the exact source revision and records every ignored
finding in canonical evidence. When the exact source revision has no
`security/openvex.json` (no backports), the scan applies no VEX, accepts no
ignored finding, and the release records a null OpenVEX identity; a rootfs that
still carries an OpenVEX document is then refused. A suppression is accepted only when a tracked
fixed CVE/product declaration matches one fixable High/Critical finding below
`/usr/local`, the security backport evidence matches it one-to-one, and the
normalized rootfs contains the exact patched bytes. Any remaining fixable
High/Critical finding blocks publication. OpenVEX (when present) and backport hashes are bound
into the scan, release metadata, and SLSA materials. Publication then produces
a standalone, deterministic rootfs bundle
authorized by the matching protected `signer-*` tag. The generic package
version is the exact signer version and contains exactly:

- `inator-signer-rootfs.tar.gz`;
- `inator-signer-rootfs.spdx.json`;
- `inator-signer-rootfs.grype.json`;
- `inator-signer-rootfs.intoto.json`;
- `inator-signer-rootfs.release.json`;
- `SHA256SUMS`.

The rootfs archive normalizes ownership, timestamps and modes, materializes safe
Docker-export hard links as independent regular files, rejects unsafe links,
special nodes, path traversal and trees below symlink ancestors, and embeds an
exact file manifest plus toolchain identity. Publication snapshots all six
files through pinned read-only descriptors before its first remote request and
rereads every uploaded byte. `ci-kit` requires independently reviewed SHA-256
values for both the rootfs and `SHA256SUMS`, then verifies the complete evidence
set before each signing run. Product names, channels, platforms, protocol
versions, keys, and artifact URL templates remain app-owned policy rather than
being baked into this runtime.

The tag workflow builds the signer twice without shared build cache, compares
the normalized outputs, scans them with the pinned Grype database, and uploads
the six files using `REGISTRY_USER`/`REGISTRY_PASSWORD`. Publication is
immutable and resumable: an existing file is accepted only when its reread bytes
match exactly. The build runner never receives a product signing key. The
dedicated signer runner downloads the exact package selected by `ci-kit`; it
does not need a Docker socket.

Every published target carries digest-bound BuildKit provenance and an SBOM.
The Python runtime also embeds read-only remediation evidence, removes
`pip`/`ensurepip`, and defaults to UID/GID `10001`. The Python builder installs
only the exact `uv` wheel allowed by the manifest's SHA-256.

The Node targets use the fleet's existing multi-architecture upstream pin,
`node:26.13.1-slim@sha256:e6bedef217677b276c591795e169840edd9096dbf13f29df8ef8d1856b8820bc`,
Debian 13 like the Python base (Node 26's default `-slim` is trixie).
The embedded Node OpenSSL version is checked as exactly `3.5.9` at build and
runtime verification. The upstream slim image has no system CA bundle, so the
Node targets copy the exact hashed bundle from the manifest's digest-pinned
Python source image without installing apt OpenSSL packages. Every Node target
is built with maximum provenance and an SBOM, then scanned using the same
blocking fixable High/Critical policy as the Python targets.

The upstream image's npm 11.20.0 is verified before the stages diverge. Only the
builder replaces it: npm 12.0.2, `tar` 7.5.21, `ip-address` 10.3.1,
`brace-expansion` 5.0.12 and `undici` 6.29.1 are downloaded from exact registry
URLs with Dockerfile-level SHA-256 checksums.
The manifest and embedded security evidence bind all artifact hashes, while the
build and post-build verifier reject any stale copy of those packages anywhere
in npm's bundled dependency tree. Runtime and hybrid targets still remove or
omit every package manager and do not fetch these builder-only artifacts.

### Time-boxed scan exceptions (node-builder only)

ci-kit's scanner has no consumer exception, so a build-stage advisory that no
upstream release fixes yet would block every release. For that case only,
`security/scan-exceptions.json` can name exact advisories in one exact npm
package version at its one location in npm's bundled tree of **node-builder**,
with the owner's approval, a tracking issue and an expiry at most 31 days after
approval. `scripts/scan_node_builder.sh` runs ci-kit's scanner (at
`ciKit.revision`) on node-builder in report mode, lists every copy of the
excepted packages in the image, and `scripts/scan_exceptions.py gate` fails
unless every fixable High/Critical finding is a listed advisory in that single
copy at that version before the expiry. Any other finding, a second copy, a
different version, an expired statement or a summary it cannot read exactly
blocks; the PR scan and the release rescan both go through it. No other image
can carry an exception (runtime images ship inside applications), and
application image gates never see this file: node-builder is a build stage
whose npm tree no application copies into its final image. A tar override bump
makes the statement refuse to load until it is reviewed.

Current statement: npm 12.0.2's bundled `tar` 7.5.21, 18 High advisories
(GHSA published 2026-12-01/02, plus GHSA-343g-5v7x-x325 and
GHSA-5qxq-cgm8-6j7r of 2026-12-07, added with r15). 17 are fixed only in tar 8.x, which no npm
release bundles and which breaks npm 12; GHSA-ph3c-p786-j4rp is fixed in
7.5.24, but every tar from 7.5.22 adds four other High advisories
(`>= 7.5.22, < 8.0.0`), so 7.5.21 stays. Approved 2026-12-05,
expires 2027-01-04, tracked in runtime-images#38.

The first Node release may publish discovery tags, but the release summary
provides the only references consumers are permitted to use:

- `gitea.misaka.ai/inator3000/node-builder@sha256:<digest>`
- `gitea.misaka.ai/inator3000/node-runtime@sha256:<digest>`
- `gitea.misaka.ai/inator3000/python-node-runtime@sha256:<digest>`

All ten frontend build stages consume `node-builder`. Steaminator additionally
uses `node-builder` to lock its helper dependencies and
`python-node-runtime` for the final service image. This removes both apt-based
Node/npm installation paths without splitting the existing Python/Node process
boundary prematurely. `node-runtime` is available for a standalone worker but
must not be substituted for the hybrid image while the helpers remain Python
subprocesses.

When the runtime carries backports, its OpenVEX is also published as a
Cosign-signed, digest-bound in-toto attestation (`scripts/publish_attestation.sh`).
Gitea does not expose OCI referrers, so the exact-pinned Cosign client uses the
classic `sha256-<digest>.att` attachment with public Rekor/signing services
explicitly disabled. `ci-kit` owns the trust anchor and validates the signature,
exact subject digest, OpenVEX predicate, embedded evidence, and effective
patched files before using the VEX in a final-image scan. A runtime without
backports, such as `python-3.14.8-r5`, publishes no attestation; `ci-kit` still
verifies its digest, lineage and embedded evidence.
