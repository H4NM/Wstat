"""Fetch RSS/Atom outside the web process. Also manages feeds and keywords."""
import argparse
import calendar
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import html
import re
from urllib.parse import urlparse

import feedparser
import requests
from storage import ROOT, connect
from nvd import enrich, find_cve_id
from icons import cache_icons


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def clean(value):
    return ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', str(value))).split())


def safe_url(value):
    return value if urlparse(value).scheme in ('http', 'https') else ''


def extract_score(entry):
    number = r'(10(?:\.0+)?|[0-9](?:\.[0-9]+)?)'
    severity = r'\((?:critical|high|medium|low|none)\)'
    for key, value in entry.items():
        field = key.lower()
        if 'cvss' in field and not any(part in field for part in ('vector', 'version')):
            match = re.fullmatch(rf'\s*{number}(?:\s*/\s*10)?(?:\s*{severity})?\s*', str(value), re.I)
            if match:
                return float(match.group(1))
    text = clean(' '.join(str(entry.get(k, '')) for k in ('title', 'summary', 'description')))
    # Require a separator after a version so "CVSS 10.0" is one score.
    version = r'(?:\s*v?[234](?:\.[0-9]+)?(?=\s|:))?'
    patterns = (
        rf'\bCVSS{version}\s*(?:(?:base\s+)?score\s*)?(?:[:=]|-\s+)?\s*{number}(?!\w|\.\d|\s*/(?!\s*10\b)|\s+(?:base\s+score|score|vector)\b)',
        rf'(?<![\w.+-])(10\.0+|[0-9]\.[0-9]+)\s*(?:/\s*10(?!\w|\.\d)|{severity})',
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            return float(match.group(1))
    return None


def normalize(entry, feed):
    title = clean(entry.get('title', 'Untitled entry'))
    summary = clean(entry.get('summary', ''))
    published = entry.get('published_parsed') or entry.get('updated_parsed')
    stamp = datetime.fromtimestamp(calendar.timegm(published), timezone.utc).isoformat(timespec='seconds') if published else now()
    link = safe_url(entry.get('link', ''))
    uid = str(entry.get('id') or link or hashlib.sha256((title + summary[:4000]).encode()).hexdigest())
    cve = find_cve_id(title, link, uid, summary)
    return (feed['id'], uid, title, link, summary[:4000], stamp, int(not published),
            extract_score(entry) if feed['kind'] == 'cve' else None, cve)


@contextmanager
def feed_response(url, headers):
    response = requests.get(url, headers=headers, timeout=(10, 30), stream=True)
    try:
        if response.status_code == 403 and (urlparse(url).hostname or '').lower() in ('bleepingcomputer.com', 'www.bleepingcomputer.com'):
            response.close()
            try:
                from curl_cffi import requests as browser_requests
            except ImportError as exc:
                raise RuntimeError('BleepingComputer returned 403; install browser-compatible transport with: pip install -r requirements.txt') from exc
            # Let the browser profile supply a matching User-Agent and TLS/HTTP2 settings.
            browser_headers = {k: v for k, v in headers.items() if k.lower() != 'user-agent'}
            response = browser_requests.get(url, headers=browser_headers,
                impersonate='chrome', timeout=(10, 30), stream=True)
        yield response
    finally:
        response.close()


def fetch(feed):
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', 'Accept': 'application/rss+xml, application/atom+xml, application/xml, text/xml'}
    if feed['etag']:
        headers['If-None-Match'] = feed['etag']
    if feed['modified']:
        headers['If-Modified-Since'] = feed['modified']
    try:
        with feed_response(feed['url'], headers) as response:
            if response.status_code == 304:
                return feed, [], None, {}, True
            response.raise_for_status()
            chunks, size = [], 0
            for chunk in response.iter_content(65536):
                size += len(chunk)
                if size > 10 * 1024 * 1024:
                    raise ValueError('Feed exceeds 10 MB limit')
                chunks.append(chunk)
            parsed = feedparser.parse(b''.join(chunks))
            if not parsed.get('version') or (parsed.get('bozo') and not parsed.entries):
                raise ValueError('URL did not return a readable RSS or Atom feed')
            return feed, [normalize(e, feed) for e in parsed.entries], None, dict(response.headers), False
    except Exception as exc:
        return feed, [], str(exc)[:500], {}, False


def ingest(db):
    feeds = [dict(row) for row in db.execute('SELECT * FROM feeds WHERE enabled=1')]
    failures = 0
    with ThreadPoolExecutor(max_workers=6) as pool:
        for feed, entries, error, headers, unchanged in pool.map(fetch, feeds):
            stamp = now()
            with db:
                if error:
                    failures += 1
                    db.execute('UPDATE feeds SET last_checked=?,error=? WHERE id=?', (stamp, error, feed['id']))
                else:
                    db.executemany('''INSERT INTO entries(feed_id,uid,title,link,summary,published,timestamp_inferred,cvss,cve_id)
                        WITH incoming(feed_id,uid,title,link,summary,published,timestamp_inferred,cvss,cve_id)
                        AS (VALUES(?,?,?,?,?,?,?,?,?))
                        SELECT i.feed_id,i.uid,i.title,i.link,i.summary,i.published,i.timestamp_inferred,
                               COALESCE(s.score,i.cvss),COALESCE(i.cve_id,previous.cve_id)
                        FROM incoming i JOIN feeds f ON f.id=i.feed_id
                        LEFT JOIN entries previous ON previous.feed_id=i.feed_id AND previous.uid=i.uid
                        LEFT JOIN cve_scores s ON f.kind='cve' AND s.cve_id=COALESCE(i.cve_id,previous.cve_id)
                        WHERE 1
                        ON CONFLICT(feed_id,uid) DO UPDATE SET
                        title=excluded.title,link=excluded.link,summary=excluded.summary,
                        cvss=CASE WHEN entries.cve_id IS excluded.cve_id THEN COALESCE(excluded.cvss,entries.cvss)
                                  ELSE excluded.cvss END, cve_id=excluded.cve_id,
                        published=CASE WHEN excluded.timestamp_inferred=0 THEN excluded.published ELSE entries.published END,
                        timestamp_inferred=CASE WHEN excluded.timestamp_inferred=0 THEN 0 ELSE entries.timestamp_inferred END''', entries)
                    db.execute('''UPDATE feeds SET last_checked=?,last_success=?,error=NULL,
                        etag=COALESCE(?,etag),modified=COALESCE(?,modified) WHERE id=?''',
                        (stamp, stamp, headers.get('ETag'), headers.get('Last-Modified'), feed['id']))
            print(f"{feed['name']}: {error or ('unchanged' if unchanged else str(len(entries)) + ' entries')}")
    return failures


def add_feed(db, url, kind=None, name=None):
    if not safe_url(url) or not urlparse(url).hostname:
        raise ValueError('Feed URL must be an absolute HTTP(S) URL')
    kind = kind or ('cve' if 'cvefeed.io' in url else 'news')
    db.execute('INSERT INTO feeds(url,name,kind) VALUES(?,?,?) ON CONFLICT(url) DO UPDATE SET enabled=1',
               (url, name or urlparse(url).hostname.removeprefix('www.'), kind))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init', help='Import URLs without deleting existing sources')
    init.add_argument('--file', default=str(ROOT / 'urls.txt'))
    sub.add_parser('fetch')
    icons = sub.add_parser('icons', help='Cache source logos locally')
    icons.add_argument('--refresh', action='store_true', help='Replace existing icons if downloads succeed')
    enrichment = sub.add_parser('enrich', help='Refresh CVSS scores from NIST NVD without fetching RSS')
    enrichment.add_argument('--limit', type=int, default=500)
    sub.add_parser('feeds')
    add = sub.add_parser('add-feed')
    add.add_argument('url'); add.add_argument('--kind', choices=['cve', 'news']); add.add_argument('--name')
    remove = sub.add_parser('remove-feed', help='Disable a source, preserving its history')
    remove.add_argument('url')
    keywords = sub.add_parser('keywords')
    keywords.add_argument('action', choices=['list', 'add', 'remove'])
    keywords.add_argument('keyword', nargs='?')
    args = parser.parse_args()
    with connect(write=True) as db:
        if args.command == 'init':
            from pathlib import Path
            for url in dict.fromkeys(re.findall(r'https?://[^\s"<> ,]+', Path(args.file).read_text())):
                add_feed(db, url)
            print('Feed configuration imported. Run: python collect.py fetch')
        elif args.command == 'fetch':
            failures = ingest(db)
            cache_icons(db)
            failures += enrich(db)
            if failures:
                print(f'{failures} source(s) failed; existing entries preserved.')
                raise SystemExit(1)
        elif args.command == 'icons':
            if cache_icons(db, refresh=args.refresh):
                raise SystemExit(1)
        elif args.command == 'enrich':
            if args.limit < 1:
                parser.error('--limit must be positive')
            if enrich(db, limit=args.limit):
                raise SystemExit(1)
        elif args.command == 'add-feed':
            add_feed(db, args.url, args.kind, args.name)
        elif args.command == 'remove-feed':
            db.execute('UPDATE feeds SET enabled=0 WHERE url=?', (args.url,))
        elif args.command == 'feeds':
            for row in db.execute('SELECT * FROM feeds'):
                print(f"{'ON ' if row['enabled'] else 'OFF'} {row['kind']:4} {row['url']} {row['error'] or ''}")
        elif args.command == 'keywords':
            if args.action == 'list':
                for row in db.execute('SELECT keyword FROM keywords ORDER BY keyword'): print(row['keyword'])
            elif not args.keyword or not args.keyword.strip():
                parser.error('Supply a nonempty keyword')
            elif args.action == 'add':
                db.execute('INSERT OR IGNORE INTO keywords VALUES(?)', (args.keyword.strip(),))
            else:
                db.execute('DELETE FROM keywords WHERE keyword=?', (args.keyword.strip(),))

if __name__ == '__main__':
    main()
