## Grype image scan

- Target: `gitea.misaka.ai/inator3000/node-builder:sha-fb8f15a5d7eaf6c8f1807c935efce03927384430`
- Runtime image target ID: `sha256:eb8a72947c78d54a9ee99ff1b6382a877cbb4c287980ea2bef5ee8ffe2d3b44c`
- Scanned archive config ID: `sha256:e40c78da0cfd72c6cd8373ebaefb39f02cbaf4712f5319748729c06a5e37005b`
- Application version: `26.13.1-npm12.0.2-r12`
- Revision: `fb8f15a5d7eaf6c8f1807c935efce03927384430`
- Scanner: `0.117.0` (`anchore/grype:v0.117.0@sha256:ddf9e9f204049f3a4a0955ef70873cabab6a31432125ad4f20a490b54950a253`)
- Vulnerability DB built: `2026-12-05T06:20:24Z`

| Severity | Matches | Fix available |
| --- | ---: | ---: |
| Critical | 0 | 0 |
| High | 72 | 16 |
| Medium | 74 | 14 |
| Low | 12 | 1 |
| Negligible | 54 | 0 |
| Unknown | 0 | 0 |

Blocking policy: High/Critical findings with a listed fixed version fail the job. Unfixed findings remain visible.

### High/Critical findings with an available fix

| Severity | Vulnerability | Package | Installed | Fixed versions |
| --- | --- | --- | --- | --- |
| High | GHSA-3wwj-8j6r-q339 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-4pf9-5fpx-xmr6 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-7c32-79xj-j3jp | tar | 7.5.21 | 8.0.2 |
| High | GHSA-9239-v992-p74f | tar | 7.5.21 | 8.0.0 |
| High | GHSA-9hmx-4f52-v64x | tar | 7.5.21 | 8.0.0 |
| High | GHSA-ffhw-4r4q-5cwv | tar | 7.5.21 | 8.0.0 |
| High | GHSA-gvrf-jx37-rjv5 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-hqgx-p3r3-2cfg | tar | 7.5.21 | 8.0.0 |
| High | GHSA-jmj2-9c5q-vw73 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-mhqm-9wj8-w7r4 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-mpg7-vg3p-wc3m | tar | 7.5.21 | 8.0.0 |
| High | GHSA-ph3c-p786-j4rp | tar | 7.5.21 | 7.5.24 |
| High | GHSA-qv2w-fc3h-pm27 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-rgjp-p5j7-w36x | tar | 7.5.21 | 8.0.0 |
| High | GHSA-wpwg-r92p-fjjh | tar | 7.5.21 | 8.0.0 |
| High | GHSA-xm6h-2993-3ch9 | tar | 7.5.21 | 8.0.0 |

Blocking image gate rejected 16 fixable High/Critical finding(s).
