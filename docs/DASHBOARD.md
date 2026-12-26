# Static dashboard

The zero-build dashboard lives in `src/main/resources/static/` and is served by
Spring Boot at `/`. The Pages workflow publishes the same files without a
frontend package manager or compilation step.

For GitHub Pages, configure the repository variable
`ZEROFLAW_API_BASE_URL` with the HTTPS origin of the deployed ZeroFlaw API
(for example, `https://api.example.com`). The dashboard uses that origin for
`/api/v1/public/stats` and `/api/v1/scans/validate`. The API permits cross-origin
requests for those public endpoints. If the variable is unset, the page displays
a configuration notice instead of sending API requests to the GitHub Pages host.

The npm download count is the npm registry's rolling one-year value. GitHub
release asset download counts are cumulative across the most recent 100
releases. The dashboard labels these different measurement periods rather than
presenting them as a single lifetime total.

The scanner does not persist submitted source code. Scan records and reports may
retain scan metadata and finding/remediation details. Public telemetry accepts
`SCAN`, `REPORT`, and `CERTIFICATE` events at `POST /api/v1/public/telemetry`
with JSON such as `{"event":"REPORT"}`; callers should submit an event only when
that operation was not already counted by a server-side controller.
