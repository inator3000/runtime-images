## Grype image scan

- Target: `gitea.misaka.ai/inator3000/node-builder:sha-59c4c95c231fd742034d8f505530ffa16e769259`
- Runtime image target ID: `sha256:d5194a7ee7407d5b4360c8e799518d2b53964022b8f4d376aa8c957213e014d2`
- Scanned archive config ID: `sha256:9930d53e24913527a8b8b8ab330b1b02f639d4001aed29977530add3d20b69ae`
- Application version: `26.13.1-npm12.0.2-r13`
- Revision: `59c4c95c231fd742034d8f505530ffa16e769259`
- Scanner: `0.117.0` (`anchore/grype:v0.117.0@sha256:ddf9e9f204049f3a4a0955ef70873cabab6a31432125ad4f20a490b54950a253`)
- Vulnerability DB built: `2026-12-09T06:24:53Z`

| Severity | Matches | Fix available |
| --- | ---: | ---: |
| Critical | 0 | 0 |
| High | 76 | 18 |
| Medium | 67 | 14 |
| Low | 11 | 1 |
| Negligible | 54 | 0 |
| Unknown | 0 | 0 |

Report policy: vulnerability findings do not fail the job. Scanner/runtime/report errors still fail closed.

### High/Critical findings with an available fix

| Severity | Vulnerability | Package | Installed | Fixed versions |
| --- | --- | --- | --- | --- |
| High | GHSA-343g-5v7x-x325 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-3wwj-8j6r-q339 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-4pf9-5fpx-xmr6 | tar | 7.5.21 | 8.0.0 |
| High | GHSA-5qxq-cgm8-6j7r | tar | 7.5.21 | 8.0.0 |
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
