# OpenELS Portal (`website/`)

Static bilingual portal (`https://openels.org/` and `https://openels.org/zh/`) and machine-readable JSON API (`/api/v1/*.json`), deployed directly from `website/public/` (Cloudflare Pages compatible, zero backend runtime).

## Data Synchronization (Single Source of Truth)

All stack versions, immutable tags, upstream commit SHAs, APT snapshots, and `/api/v1/*.json` payloads are generated deterministically from `recipes/*.yaml` via:

```bash
uv run --project tools openels render --repo-root .
```

This command keeps the following files in sync (enforced in CI via `openels render --check`):
- `website/public/api/v1/catalog.json`
- `website/public/api/v1/mysql/*.json`
- `website/public/api/v1/runtime/*.json`
- `website/public/assets/openels-data.js`

## Local Preview

```bash
python3 -m http.server 8890 --directory website/public
# English: http://127.0.0.1:8890/
# Chinese: http://127.0.0.1:8890/zh/
```

## Cloudflare Pages Deployment Settings

- **Build command**: *(none — pure static output, or `uv run --project tools openels render --check`)*
- **Build output directory**: `website/public`
- **Custom headers**: configured via `website/public/_headers` (security headers + CORS on `/api/v1/*`)
