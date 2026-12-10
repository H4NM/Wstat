# WorldStatus security audit

Date: 10 December 2026. Scope: repository application code, installation script, active SQLite source configuration, browser resources, installed Python distributions, and public source identity research. This is a point-in-time code/configuration review, not a penetration test or malware certification.

## Assessment

No evidence of intentional data exfiltration, embedded analytics, hidden remote scripts, arbitrary code execution from feeds, or knowingly malicious configured destinations was found in the application code. The active sources have recognizable publisher, vendor, research, or government identities. This does not certify their present DNS, hosting, content, or software supply chains as uncompromised.

The main actionable risks are inherited HTTP credentials, unrestricted outbound redirects/destinations, dependency reproducibility, and the extra native dependency needed for BleepingComputer. The dashboard should remain on loopback or behind authenticated access. All active source URLs now start with HTTPS; automatic redirects can still leave those hosts or downgrade transport.

Only two application/configuration changes were made during this audit, explicitly requested by the user: the CVE header label was removed, and Palo Alto's feed URL was upgraded from HTTP to HTTPS in both `urls.txt` and SQLite. Other findings below remain open.

## Findings and priority

| ID | Priority | Finding | Evidence and consequence | Recommended action |
| --- | --- | --- | --- | --- |
| A1 | Medium, resolved at configuration level | Palo Alto source started over HTTP | The previous `http://researchcenter.paloaltonetworks.com/feed/` allowed interception or replacement before an HTTPS redirect. Changed to `https://researchcenter.paloaltonetworks.com/feed/`, preserving the feed and saved entries. | Also enforce HTTPS on redirects, not just initial URLs. Live TLS/redirect verification is still outstanding. |
| A2 | Medium, conditional credential exposure | Requests inherits `.netrc` credentials and proxy environment | `requests.get` is used directly in `collect.py`, `icons.py`, and `nvd.py`. A controlled test confirmed the default session can attach matching `.netrc` authentication. A configured publisher, Google, or redirected destination could receive matching credentials from the collector user's environment. No existing credential files were read during this audit, and their presence is unknown. | Use dedicated HTTP sessions that explicitly suppress ambient authentication. Run the collector as a separate user without unrelated credentials. Configure any needed proxy/CA settings explicitly rather than assuming they are unwanted. |
| A3 | Medium | Dependency installs are not reproducible or hash-verified | `requirements.txt` contains version ranges for four direct dependencies and leaves transitive dependencies unlocked. `install.sh` installs them without a hash lock, approved wheel inventory, or vulnerability gate. Existing vulnerable versions within a range can also remain installed. | Review and lock the complete dependency graph with hashes; install with `--require-hashes`; maintain an update/advisory process. Prefer vetted wheels and a controlled package index. Do not equate locking an old release with fixing it. |
| A4 | Medium, applicability unresolved | Native networking stack added for one feed | Installed `curl_cffi` 0.14.0 reports `libcurl/8.15.0-IMPERSONATE`, BoringSSL, zlib 1.3, brotli 1.1.0, zstd 1.5.6, c-ares 1.30.0, nghttp2 1.63.0, ngtcp2 1.11.0, and nghttp3 1.9.0. These bundled components require separate advisory/backport review. An OS libcurl upgrade does not automatically replace them. Upstream curl publishes security issues for the 8.15.0 version line, but exploitability and patches in this fork were not established. | Decide whether BleepingComputer justifies this dependency. If retained, verify the wheel's native component provenance and patch status; include bundled components in the SBOM/advisory review. |
| A5 | Medium in a hostile configuration or compromised feed scenario; lower in this trusted local CLI setup | Outbound destination policy is permissive | `add_feed` accepts any HTTP(S) hostname, including localhost, confirmed using a temporary DB. Requests follows redirects without a host/IP allowlist. Article links accept any HTTP(S) target, though the collector does not fetch those links. There is no remote feed-management endpoint, so this is not an unauthenticated web SSRF finding. | Restrict feed destinations and redirect hops; reject private, loopback, link-local, metadata-service IPs, embedded credentials, and HTTPS downgrades. Use network egress policy to handle DNS rebinding and resolution races. |
| A6 | Low for public feeds; privacy-relevant | Google receives the selected source hostnames during icon downloads | `icons.py` calls `www.google.com/s2/favicons` with each source hostname. Google sees the collector's public IP and requested domain list when filling/refreshing the cache, including on retries for missing icons. Saved PNGs are served locally. | For strict egress isolation, prepackage approved icons or download directly from publisher sites with reviewed redirect rules. No Google request is needed on dashboard visits. |
| A7 | Low on loopback; material if published | No authentication and missing browser hardening headers | Flask binds to `127.0.0.1`, which is appropriate for local display. The response has no CSP, `X-Content-Type-Options`, `Referrer-Policy`, or frame protection. Publishing through a reverse proxy without authentication exposes the dashboard, including matched keywords shown in the UI. | Keep loopback binding; authenticate any network exposure; add restrictive CSP, `nosniff`, no-referrer, and frame restrictions. Do not turn on debug mode or use the Flask development server as a public production server. |
| A8 | Low, local-access dependent | Database permissions and retention are broader than necessary | Observed `data/` mode 0775, SQLite DB and WAL 0644. Other users with directory traversal may read feed configuration and keywords; actual access depends on parent-directory permissions. Removed sources retain history. Feed errors can include raw exception URLs, potentially retaining future URL tokens. Database and cache growth have no retention policy. | Use dedicated ownership and restrictive directory/DB/WAL permissions, avoid credentials/tokens in URLs, redact error URLs, and define retention. Git ignores DB/cache files, but logs and environment files are not generically excluded. |
| A9 | Low, defense in depth | Some downloaded content is only partially bounded/validated | RSS, PNG downloads and bulk gzip data have byte limits. PNG acceptance checks only its magic bytes, not complete decoding or dimensions. Individual NVD API JSON and `.meta` responses lack explicit body-size caps. Large bulk JSON can also consume considerably more RAM when decoded into Python objects than its 512 MB byte limit. | Add bounded reads to all download paths; constrain icon dimensions or use vetted bundled icons; reduce bulk memory footprint and run with resource limits if necessary. |

## Where information leaves the machine

| Activity | Destination | What is sent or exposed |
| --- | --- | --- |
| RSS collection | The 13 active hosts listed below, plus any followed redirects | Public source URL/path, source IP, request timing, browser-like User-Agent, and saved ETag/Last-Modified validators. Potential inherited `.netrc` credentials as described in A2. |
| Single-CVE enrichment | `services.nvd.nist.gov` | CVE ID, public IP/timing, optional `NVD_API_KEY` header. The API key is not stored in SQLite by this application. Custom API-key headers need strict redirect handling because they are not the standard Authorization header. No observed key leak was established. |
| Bulk enrichment | `nvd.nist.gov` | `modified` or CVE-year snapshot names, public IP/timing; no API key or individual CVE list is sent by the bulk downloader. |
| Initial/missing/refresh icon collection | `www.google.com`, potentially Google's icon redirect infrastructure | Source hostname in a query parameter and public IP/timing. Images are then saved locally. |
| Installing/updating dependencies | Configured pip index and artifact hosts; source builds may access additional build hosts | Package names/versions and installer/network metadata. Actual pip index/proxy credentials were deliberately not printed or inspected. `curl_cffi` source builds can download prebuilt native libraries from GitHub. |
| Browser dashboard visits | Local application only for JS/CSS/icons | No application-defined analytics, remote fonts, remote scripts, telemetry, or remote image requests found. Article hyperlinks contact external sites only when clicked; they use `noopener noreferrer`. Browser extensions, browser prefetch behavior, reverse-proxy additions, and injected infrastructure were outside scope. |

Keywords are used locally for matching and prioritization. They are not explicitly sent to feed publishers, Google, or NVD. The chosen CVE ID in a single-record lookup can reveal interest in that vulnerability. Displayed keyword tags and stored keywords can reveal products of interest to anyone who can read the dashboard/database.

## Active source identity review

There are 13 active feeds, with no embedded URL credentials or query tokens in the checked configuration. Their 380 stored active article links were on expected publisher domains; links were not followed or reputation-certified. Feed-controlled text can still contain malicious links after a publisher compromise; domain identity alone does not establish content integrity.

| Configured host | Identity / assessment | Identity evidence / limitation |
| --- | --- | --- |
| `cvefeed.io` | Public third-party vulnerability aggregator; acceptable for discovery with lower assurance than a primary authority. Scores are separately selected from NVD. | [Service documentation](https://docs.cvefeed.io/integrations/rss-feeds/), [about page](https://cvefeed.io/about/). Not a government CVE authority. Discovery titles, coverage, dates, and links still depend on this source. |
| `www.nist.gov` | NIST government domain and official cybersecurity blog. | [NIST's NVD overview](https://www.nist.gov/itl/nvd). CVSS API and bulk hosts are also under `nist.gov`. |
| `www.cert.se` | Sweden's national CSIRT. | [CERT-SE identity and mission](https://www.cert.se/om-cert-se/). |
| `researchcenter.paloaltonetworks.com` | Legacy subdomain of Palo Alto Networks; changed to HTTPS. Publisher identity is recognizable; exact current redirect chain remains unverified. | [Palo Alto Unit 42](https://www2.paloaltonetworks.com/unit42). Consider its current canonical RSS endpoint after verification. |
| `isc.sans.edu` | SANS Internet Storm Center. | [Official overview](https://isc.sans.edu/about.html). |
| `krebsonsecurity.com` | Brian Krebs' security journalism site. | [Author identity](https://krebsonsecurity.com/about/). |
| `www.darkreading.com` | Established cybersecurity publisher, part of Informa TechTarget. | [Publisher about page](https://www.darkreading.com/about-us). |
| `www.welivesecurity.com` | ESET's security research/publication site. | [ESET affiliation](https://www.welivesecurity.com/en/company/about-us/). |
| `blog.cloudflare.com` | Cloudflare's corporate blog subdomain. | [Cloudflare blog](https://blog.cloudflare.com/). |
| `cloudsecurityalliance.org` | Cloud Security Alliance industry organization. | [Organization about page](https://cloudsecurityalliance.org/about). |
| `cloudblog.withgoogle.com` | Google Cloud's established legacy RSS host; saved articles point to `cloud.google.com`. Exact current feed access/redirects remain unverified here. | [Google Cloud security blog](https://cloud.google.com/blog/products/identity-security), [independent RSS directory mapping](https://feeder.co/discover/3527517dc3/cloud-google-com-blog). This is supporting identity evidence, not proof of this feed's live integrity. |
| `www.recordedfuture.com` | Recorded Future threat-intelligence vendor. | [Company site](https://www.recordedfuture.com/), [company history](https://www.recordedfuture.com/our-story). |
| `www.bleepingcomputer.com` | Established security/technology news publication. A 403 does not make it malicious. | [Publisher identity](https://www.bleepingcomputer.com/about/). Browser-compatible retry adds A4's supply-chain cost. |

Disabled sources (US-CERT/CISA legacy URLs, Malwarebytes, Trend Micro, Forensic Focus, 0dayfans) remain in SQLite for history and are not selected by the collector or icon cache. They are not automatically contacted by current code. Re-importing an old URL list or using `add-feed` can reactivate them.

## Software supply chain and advisory checks

Installed distribution snapshot:

```text
Flask 3.1.3                 Werkzeug 3.1.9
Jinja2 3.1.6                MarkupSafe 3.0.4
blinker 1.9.0              click 8.5.1
itsdangerous 2.2.0          feedparser 6.0.14
feedparser-sgmllib 2.1.0    requests 2.34.2
urllib3 2.8.0              charset-normalizer 3.5.3
idna 3.21                  certifi 2026.11.20
curl_cffi 0.14.0           cffi 2.1.1
pycparser 3.12             pip 24.0
Python 3.12.3
```

The direct dependency names match their established projects; no obvious typosquatted package name or VCS/URL-based requirement was found. Installed direct-URL metadata was absent for the inspected direct packages. This does not independently prove which index served each wheel or authenticate the original artifact bytes.

`feedparser-sgmllib` initially warranted scrutiny because it is an unfamiliar transitive dependency, but the installed feedparser explicitly requires it, and its [PyPI metadata](https://pypi.org/pypi/feedparser-sgmllib/2.1.0/json) identifies the feedparser maintainer/project. Its presence is not by itself a suspicious dependency substitution.

`curl_cffi` is a real public project, not a Chrome/Google component. Its [documentation](https://curl-cffi.readthedocs.io/en/stable/dev.html) describes bundling precompiled native libcurl-impersonate code and downloading that library for source builds. This is a meaningful extra trust boundary, even though no malicious behavior was observed in the application integration. [Upstream curl's version-specific security page](https://curl.se/docs/vuln-8.15.0.html) is relevant to the installed native version string; fork patches and exact feature exposure need separate review before assigning applicable CVEs.

pip 24.0 is old. [CVE-2025-8869](https://github.com/advisories/GHSA-4xh5-x5gv-qwph) lists pip through 25.2 and a fix in 25.3, but its vulnerable extraction fallback is bypassed on Python versions implementing PEP 706. The inspected Python is 3.12.3, so this advisory is not established as exploitable here merely from the pip version. Update the installer as maintenance, and review Python patch-level security separately; no complete Python/OS advisory audit was performed.

Automated PyPI version/advisory queries from the Python process failed for all 18 distributions because of DNS restrictions. Public package metadata and selected advisories could be checked through the web research tool, but that is not equivalent to a complete `pip-audit`/OSV scan. **The dependency vulnerability status is incomplete, not clean.** Run an approved scanner against the installed inventory on a network-enabled host and include bundled native libraries. Do not upload `.env`, API keys, DB contents, or entire environment variables to an advisory service; a package/version inventory is sufficient.

## Positive controls and verification

- Flask's SQLite connection uses `mode=ro` and `PRAGMA query_only=ON`; no remote write/configuration endpoint exists.
- SQL values use bound parameters; no observed raw user-value SQL interpolation.
- RSS HTML is reduced to text, and Jinja autoescaping remains enabled. No `safe`/raw HTML rendering or untrusted-template evaluation was found.
- Non-HTTP(S) article links are rejected during ingestion. HTTP(S) links still need host policy if click safety is required.
- The collector passes downloaded bytes to feedparser, rather than asking it to fetch arbitrary entry links; feed enclosures, article pages, and inline feed images are not automatically fetched by application code.
- TLS verification is not disabled in application HTTP calls. No certificate bypass flag was found.
- Download byte limits, timeouts, separate collector/web processes, and atomic cache updates reduce several failure modes.
- NVD bulk JSON is checked against the SHA-256 from the official HTTPS `.meta` file. This detects mismatch/corruption; it is not an independent digital signature against compromise of the same upstream publisher.
- `.gitignore` excludes SQLite data, the virtual environment, and downloaded icon cache.
- `pip check` passed.
- All 18 regression tests passed, including HTML escaping, unsafe-link rejection, read-only DB, bulk checksum validation, local icon caching, and feed transport behavior.
- Verified dashboard GET succeeds with `requests.get` replaced by a function that would fail on an outbound request. No server-side dashboard HTTP request occurred in this path.
- Verified dashboard serves no database at `/data/worldstatus.db` (404), and POST `/` is rejected (405).
- Verified removal of the requested CVE header label and absence of active HTTP source URLs after the Palo Alto change.
- Compared installed distribution files with their own RECORD hashes: 18 distributions, 928 hashed files, zero missing/mismatched files. This detects changes relative to installed metadata, not a malicious package with matching self-supplied metadata or runtime/native code behavior. No public-registry hash comparison was possible.

## Remaining verification limits

Direct DNS/HTTP checks to publisher and advisory endpoints were blocked in the execution environment. Therefore live redirect destinations, current TLS certificates, domain ownership changes, current threat-intelligence/blocklist status, actual network traffic, all dependency CVEs, and native-library patch status remain unverified. Public identity checks support legitimacy; they do not prove the absence of a current compromise. No secret files were opened, no suspicious domains were intentionally visited, no external messages were sent, and no existing API key was deliberately disclosed.

Recommended order: isolate HTTP credentials and constrain egress/redirects; lock and scan dependencies including native code; add browser headers and review file permissions; decide whether to retain cvefeed.io discovery and the BleepingComputer-specific transport under the desired trust policy.
