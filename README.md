# WorldStatus

A calm, responsive security dashboard built with Flask and SQLite. A separate collector fetches RSS/Atom; the web application opens SQLite in **read-only mode** and never fetches feeds or changes configuration. No frontend build, API keys, or external fonts required.

## Start

Python 3.10+:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python collect.py init
python collect.py fetch
python app.py
```

Open http://127.0.0.1:5000. Failed feeds do not prevent successful sources from being saved. The collector exits with status 1 if any source fails; check `python collect.py feeds`  for details. Some supplied URLs may be outdated, block automated clients, or return an HTML page rather than RSS. Replace these with working RSS/Atom endpoints using the commands below.

The app also serves a helpful empty state before initialization. Feed data is never invented or seeded with demo stories.

## Feeds and priority keywords

`init` reads both plain URLs and the supplied `"url": "…"` lines from `urls.txt`. It adds/reactivates feeds without erasing history. Editing the file alone does not remove a previously imported source; use `remove-feed`.

```bash
python collect.py feeds
python collect.py add-feed "https://example.com/feed.xml" --name "Example research" --kind news
python collect.py add-feed "https://example.com/vulnerabilities.xml" --kind cve
python collect.py remove-feed "https://example.com/feed.xml"
python collect.py keywords add "IIS"
python collect.py keywords add "Microsoft Exchange"
python collect.py keywords list
python collect.py keywords remove "IIS"
```

Removal disables the source and hides its entries while keeping its history. Adding the URL again reactivates it. Feed URLs must be HTTP(S). The cvefeed.io source is automatically classified as CVEs; other sources default to news. Use `--kind cve` for additional vulnerability sources.

Keywords are case-insensitive title substrings. Matches rank first and are highlighted blue, followed by CVSS descending and publication time descending. The CVE queue shows at most 25 entries. Entries with the same CVE ID are counted once. Only structured scores retrieved from NIST NVD are displayed and used for ranking. Unknown scores are displayed as a dash with a pending label and sort last within their priority group; RSS text scores are not trusted. Each score shows its CVSS version and scoring organization. Counts cover all enabled CVE feeds, independent of the visible 25, using publication dates in UTC. Entries without publication/update dates use first-seen time and are labeled; these entries are excluded from publication counts.

The dark monitor layout displays the latest 40 news entries by publication timestamp alongside the CVE queue and metrics. It has no navigation, search, filters, dialogs, or pagination controls. The page reloads every 60 seconds without user interaction; this only rereads the database. Feed and keyword configuration stays in the CLI to keep the web app read-only.

## Run the collector periodically

For example, collect every 15 minutes using cron (adjust the path):

```cron
*/15 * * * * cd /path/to/WorldStatus && .venv/bin/python collect.py fetch >> /path/to/WorldStatus/collector.log 2>&1
```

The collector uses six concurrent downloads, conditional HTTP requests, bounded downloads, timeouts, and idempotent entry updates. SQLite WAL lets collection and dashboard reads coexist. Store the database on a local disk. The default database is `data/worldstatus.db`; set `WORLDSTATUS_DB` to an absolute path **for both processes** to override it.

For a persistent web process, install Gunicorn and run:

```bash
pip install gunicorn
 gunicorn --bind 127.0.0.1:5000 --workers 2 app:app
```

Flask's development server is suitable for local use. Put authentication at your reverse proxy if exposing the dashboard beyond a trusted network.

## Verification

```bash
python -m unittest discover -s tests -v
```

Tests use an isolated temporary database and mocked network results. They cover keyword precedence, the 25-row limit, publication counts, HTML escaping, chronological news ordering, monitor layout, disabled feeds, database write protection, missing-database behavior, score extraction, unsafe feed links, and preservation of history on collection errors.

## Source cleanup (10 December 2026)

`urls.txt` and the active SQLite configuration now contain 15 sources. Removed sources are disabled in SQLite, retaining their saved history; they are also absent from `urls.txt` so `init` will not reactivate them.

| Source | Change | Evidence / limitation |
| --- | --- | --- |
| US-CERT legacy alerts | Disabled and removed from URL list | Redirects to the old CISA `/ncas/alerts.xml` path, which returned 403. |
| CISA advisories web page | Disabled and removed from URL list | Supplied URL is a web page and returned 403. The current RSS candidate is `https://www.cisa.gov/cybersecurity-advisories/all.xml`, but access could not be verified. |
| Trend Micro legacy feed | Disabled and removed from URL list | Saved collection failed to resolve `feeds.trendmicro.com`. |
| BleepingComputer | Disabled and removed from URL list | Latest saved collection returned 403. It previously succeeded, so the block may be temporary. |
| Google Cloud Security | Replaced with `https://cloudblog.withgoogle.com/products/identity-security/rss/` | Previous URL returned non-feed content. The replacement is documented externally but has not yet been verified by the collector here. |

Fresh outbound HTTP checks were blocked by the development environment's DNS restrictions. These changes use saved collection results and endpoint research; they do not establish that the removed sources are permanently unavailable. The 14 unchanged sources had successful saved collections. Run `python collect.py fetch` on a network-enabled host to verify all 15 active sources. No previously successful source was disabled merely because this development environment cannot resolve external hosts.

To retry a disabled source later, use `add-feed` with its URL. For CISA, use the current RSS URL above rather than either removed URL.


## Trusted CVSS scores from NIST NVD

RSS remains the discovery mechanism, but scores come exclusively from the official [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities). NVD distributes both NIST and contributor/CNA assessments; the displayed organization identifies who actually scored the vulnerability. This does not imply NIST authored every score. No score is guessed from text or calculated from a partial vector.

`python collect.py fetch` automatically enriches up to 500 due CVEs after collecting RSS. To enrich existing entries separately:

```bash
python collect.py enrich --limit 500
```

The collector creates the `cve_scores` cache table automatically, including in existing databases. Run a collector command before restarting the app after this update. Flask only reads this cache and makes no network requests.

Selection is deterministic: CVSS 4.0, then 3.1, then 3.0, then 2.0. Within the selected version prefer `nvd@nist.gov`, then a Primary assessment, then scoring organization alphabetically. If the same organization publishes multiple assessments, select its highest base score. The UI shows the selected version and organization; scores from different CVSS versions are not identical measures. Rejected records or records without valid metrics show pending rather than retaining a withdrawn assessment. A successful response without a score clears a previously cached score; a failed HTTP request preserves it and marks it cached in the UI.

Scored records are refreshed after 24 hours; pending records are retried after six hours. Never-looked-up records and older due records are processed with keyword matches first, then publication time. Processing is bounded to 500 per standard fetch; use a larger `--limit` for an initial backfill. This cache covers CVEs discovered by the configured RSS feeds, not the entire CVE catalogue; publication metrics still describe the locally collected records.

When **two or more CVEs are due**, the collector uses the official [NVD JSON 2.0 bulk feeds](https://nvd.nist.gov/vuln/data-feeds). It reads the modified snapshot first, then one yearly snapshot for each CVE-ID year with unresolved records. It saves results only for the requested CVEs. No individual API requests or per-CVE rate-limit sleeps are used for that batch. Initial yearly downloads can be substantial, but each download covers all requested CVEs in that year.

Archives are cached in `nvd-cache/` alongside the SQLite database. Modified snapshots are checked at most every two hours; yearly snapshots daily. NIST's `.meta` SHA-256 is validated against the uncompressed JSON before a new archive is accepted. If the published checksum is unchanged, the existing archive is reused. Downloads and decompression have size limits, and cache files are replaced atomically. The cache may use hundreds of MB for several yearly snapshots.

When **exactly one CVE is due**, the collector uses the single-record NVD API. Optionally set `NVD_API_KEY` in the collector's environment to use a NIST-issued API key. No key is required for either path. See [NVD developer guidance](https://nvd.nist.gov/developers/start-here).

On an HTTP, checksum, or parsing error, existing score values remain intact and the command exits nonzero. A failed modified snapshot stops the bulk run; an individual yearly failure preserves scores for that year's requested IDs while other years can proceed. It does not silently fall back to hundreds of API requests. Missing or recently published CVEs may lack scores; neither NVD nor this app guarantees immediate coverage.

Live endpoint verification from the development sandbox was blocked by DNS restrictions. Automated tests use representative NVD JSON responses and cover version/source preference, invalid and missing metrics, rejected records, cache freshness, batch routing, yearly fallback, checksum verification, disk-cache reuse, and failure preservation. Run enrichment on a network-enabled host to populate authoritative scores.

News source icons are displayed at 24×24 pixels from local files, with a bundled globe icon when no saved logo is available. The dashboard never requests external images. CVE titles omit a leading duplicate CVE ID and separator for display, while the ID remains above each title and original titles remain stored unchanged.

### BleepingComputer HTTP 403 fallback

If BleepingComputer returns 403 to the standard HTTP client, the collector retries once using `curl_cffi`'s Chrome TLS/HTTP2 profile and matching browser headers. Install the updated requirements before collecting. This fallback applies only to `bleepingcomputer.com`; all other feeds retain the standard HTTP client. Both paths use the same timeouts, conditional requests, RSS validation, and 10 MB download limit. It does not execute JavaScript challenges or import browser cookies, and cannot guarantee access if the site blocks the host's IP or requires a challenge. A remaining failure preserves saved entries. Live verification from the development sandbox remains blocked by DNS resolution.


### Local source logos

`python collect.py icons` downloads missing PNG logos using Google's favicon service and saves them in `static/source-icons/`. Normal `fetch` runs also cache missing icons. Saved logos are reused indefinitely without further downloads. To deliberately update them, run `python collect.py icons --refresh`; a failed refresh preserves existing files. The dashboard serves only local static image URLs and never downloads icons itself. Download failures use the bundled local globe until a later collector run succeeds. The icon cache is ignored by Git; populate it on each installation.

0dayfans has been removed from `urls.txt` and disabled in SQLite, retaining its saved history.
