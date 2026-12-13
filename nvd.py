"""Authoritative CVSS enrichment via NIST NVD API 2.0, outside Flask."""
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path
import tempfile
import os
import re
import zlib

import requests

API = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

CVE_ID = re.compile(r'\bCVE-[0-9]{4}-[0-9]{4,}\b', re.I | re.ASCII)


def find_cve_id(*fields):
    for field in fields:
        if not isinstance(field, str):
            continue
        match = CVE_ID.search(field)
        if match:
            return match.group().upper()
    return None


def valid_cve_id(value):
    return isinstance(value, str) and value.isupper() and CVE_ID.fullmatch(value) is not None


def vulnerability_records(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get('vulnerabilities'), list):
        raise ValueError('Invalid NVD response')
    return payload['vulnerabilities']


def iter_cves(records):
    for item in records:
        cve = item.get('cve') if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not valid_cve_id(cve.get('id')):
            raise ValueError('Invalid NVD record')
        yield cve


def select_metric(cve):
    """Newest CVSS version; within that version prefer NIST, then Primary."""
    if cve.get('vulnStatus') == 'Rejected':
        return None
    metrics = cve.get('metrics', {})
    if not isinstance(metrics, dict):
        raise ValueError('Invalid NVD metrics')
    for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        candidates = []
        assessments = metrics.get(key, [])
        if not isinstance(assessments, list):
            raise ValueError('Invalid NVD assessments')
        for metric in assessments:
            data = metric.get('cvssData', {}) if isinstance(metric, dict) else None
            if not isinstance(data, dict):
                raise ValueError('Invalid NVD assessment')
            score = data.get('baseScore')
            if isinstance(score, bool) or not isinstance(score, (int, float)):
                continue
            if not 0 <= score <= 10:
                continue
            source = metric.get('source', '')
            if not all(isinstance(v, str) and v for v in (source, data.get('version'), data.get('vectorString'))):
                continue
            candidates.append(metric)
        if candidates:
            candidates.sort(key=lambda m: (m['source'] != 'nvd@nist.gov',
                                           m.get('type') != 'Primary', m['source'],
                                           -m['cvssData']['baseScore']))
            metric = candidates[0]
            data = metric['cvssData']
            return data['baseScore'], data['version'], metric['source'], data['vectorString']
    return None


def enrich(db, limit=500):
    """Rate-limited, bounded enrichment. Failed requests preserve cached scores."""
    current = datetime.now(timezone.utc)
    scored_cutoff = (current - timedelta(days=1)).isoformat(timespec='seconds')
    pending_cutoff = (current - timedelta(hours=6)).isoformat(timespec='seconds')
    db.create_function('find_cve_id', 5, find_cve_id)
    db.create_function('valid_cve_id', 1, valid_cve_id)
    # Older entries can have an ID only in their link or GUID.
    with db:
        db.execute("""UPDATE entries SET cve_id=find_cve_id(cve_id,title,link,uid,summary)
            WHERE NOT valid_cve_id(cve_id) AND feed_id IN (SELECT id FROM feeds WHERE kind='cve')
              AND find_cve_id(cve_id,title,link,uid,summary) IS NOT NULL""")
        db.execute("""UPDATE entries SET cvss=s.score FROM cve_scores s
            WHERE entries.cve_id=s.cve_id AND entries.cvss IS NULL AND s.score IS NOT NULL
              AND feed_id IN (SELECT id FROM feeds WHERE kind='cve')""")
    rows = db.execute('''SELECT e.cve_id, MAX(e.published) published,
        MAX(EXISTS(SELECT 1 FROM keywords k WHERE instr(lower(e.title),lower(k.keyword))>0)) matched
        FROM entries e JOIN feeds f ON f.id=e.feed_id
        LEFT JOIN cve_scores s ON s.cve_id=e.cve_id
        WHERE f.enabled=1 AND f.kind='cve' AND valid_cve_id(e.cve_id)
          AND (s.cve_id IS NULL OR s.checked_at < CASE WHEN s.score IS NULL THEN ? ELSE ? END)
        GROUP BY e.cve_id ORDER BY matched DESC, published DESC LIMIT ?''',
        (pending_cutoff, scored_cutoff, limit)).fetchall()
    if not rows:
        return 0
    if len(rows) > 1:
        return enrich_bulk(db, rows)
    cve_id = rows[0]['cve_id']
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
               'Accept': 'application/json'}
    api_key = os.environ.get('NVD_API_KEY')
    if api_key:
        headers['apiKey'] = api_key
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    try:
        response = requests.get(API, params={'cveId': cve_id}, headers=headers, timeout=(10, 30))
        response.raise_for_status()
        records = list(iter_cves(vulnerability_records(response.json())))
        if records and (len(records) != 1 or records[0]['id'] != cve_id):
            raise ValueError('NVD returned an unexpected CVE')
        score = save_score(db, cve_id, records[0] if records else None)
        print(f'NVD {cve_id}: {score if score is not None else "pending"}')
    except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
        # Do not store exception text containing request headers or secrets.
        error = 'NVD lookup failed (' + type(exc).__name__ + ')'
        with db:
            db.execute('''INSERT INTO cve_scores(cve_id,checked_at,error) VALUES(?,?,?)
                ON CONFLICT(cve_id) DO UPDATE SET checked_at=excluded.checked_at,error=excluded.error''',
                (cve_id, stamp, error))
        print(f'{cve_id}: {error}; cached score preserved. Enrichment stopped for this run.')
        return 1
    return 0


BULK_BASE = 'https://nvd.nist.gov/feeds/json/cve/2.0/'
MAX_COMPRESSED = 128 * 1024 * 1024
MAX_JSON = 512 * 1024 * 1024


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def decode_snapshot(compressed, checksum):
    # NIST's metadata hash covers the uncompressed JSON, not the gzip archive.
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as handle:
        raw = handle.read(MAX_JSON + 1)
    if len(raw) > MAX_JSON:
        raise ValueError('NVD snapshot exceeds uncompressed size limit')
    if not isinstance(checksum, str) or hashlib.sha256(raw).hexdigest() != checksum.lower():
        raise ValueError('NVD snapshot checksum mismatch')
    return vulnerability_records(json.loads(raw))


def load_snapshot(key, cache_dir):
    """Use validated disk cache; check modified at most every 2h, years daily."""
    if not re.fullmatch(r'modified|\d{4}', key):
        raise ValueError('Invalid NVD snapshot key')
    cache_dir.mkdir(parents=True, exist_ok=True)
    archive = cache_dir / f'{key}.json.gz'
    manifest_path = cache_dir / f'{key}.meta.json'
    current = datetime.now(timezone.utc)
    ttl = timedelta(hours=2 if key == 'modified' else 24)
    manifest = None
    if archive.exists() and manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text())
            cached = decode_snapshot(archive.read_bytes(), manifest['sha256'])
            if current - datetime.fromisoformat(manifest['checked_at']) < ttl:
                return cached
        except (ValueError, KeyError, TypeError, OSError, EOFError, zlib.error):
            manifest = None
    base = BULK_BASE + f'nvdcve-2.0-{key}'
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'}
    response = requests.get(base + '.meta', headers=headers, timeout=(10, 30))
    response.raise_for_status()
    metadata = dict(line.split(':', 1) for line in response.text.splitlines() if ':' in line)
    checksum = metadata.get('sha256', '').strip()
    if not re.fullmatch(r'[a-fA-F0-9]{64}', checksum):
        raise ValueError('Invalid NVD metadata checksum')
    if manifest and manifest['sha256'].lower() == checksum.lower():
        records = cached
    else:
        with requests.get(base + '.json.gz', headers=headers, timeout=(10, 120), stream=True) as response:
            response.raise_for_status()
            chunks, size = [], 0
            for chunk in response.iter_content(65536):
                size += len(chunk)
                if size > MAX_COMPRESSED:
                    raise ValueError('NVD snapshot exceeds download size limit')
                chunks.append(chunk)
        compressed = b''.join(chunks)
        records = decode_snapshot(compressed, checksum)
        atomic_write(archive, compressed)
    atomic_write(manifest_path, json.dumps({'sha256': checksum, 'checked_at': current.isoformat()}).encode())
    return records


def save_score(db, cve_id, cve):
    metric = select_metric(cve) if cve else None
    score, version, source, vector = metric or (None, None, None, None)
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    with db:
        db.execute("""UPDATE entries SET cvss=?
            WHERE cve_id=? AND feed_id IN (SELECT id FROM feeds WHERE kind='cve')
              AND (? IS NOT NULL OR cvss=(SELECT score FROM cve_scores WHERE cve_id=?))""",
            (score, cve_id, score, cve_id))
        db.execute('''INSERT INTO cve_scores VALUES(?,?,?,?,?,?,?,NULL)
            ON CONFLICT(cve_id) DO UPDATE SET score=excluded.score,version=excluded.version,
            source=excluded.source,vector=excluded.vector,retrieved_at=excluded.retrieved_at,
            checked_at=excluded.checked_at,error=NULL''',
            (cve_id, score, version, source, vector, stamp, stamp))
    return score


def bulk_error(db, ids, exc):
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    error = f'NVD bulk lookup failed ({type(exc).__name__})'
    with db:
        db.executemany('''INSERT INTO cve_scores(cve_id,checked_at,error) VALUES(?,?,?)
            ON CONFLICT(cve_id) DO UPDATE SET checked_at=excluded.checked_at,error=excluded.error''',
            [(cve_id, stamp, error) for cve_id in ids])
    print(f'{error}; preserved cached scores for {len(ids)} CVEs.')


def enrich_bulk(db, rows):
    """One modified snapshot, plus at most one snapshot per missing CVE year."""
    database_path = db.execute('PRAGMA database_list').fetchone()[2]
    cache_dir = Path(database_path).parent / 'nvd-cache'
    remaining = {row['cve_id'] for row in rows}
    errors = (requests.RequestException, ValueError, KeyError, TypeError, OSError, EOFError, zlib.error)
    try:
        modified = load_snapshot('modified', cache_dir)
        for cve in iter_cves(modified):
            cve_id = cve.get('id')
            if cve_id in remaining:
                save_score(db, cve_id, cve)
                remaining.remove(cve_id)
    except errors as exc:
        bulk_error(db, remaining, exc)
        return 1
    failures = 0
    for year in sorted({cve_id.split('-')[1] for cve_id in remaining}):
        ids = {cve_id for cve_id in remaining if cve_id.split('-')[1] == year}
        try:
            records = load_snapshot(year, cache_dir)
            for cve in iter_cves(records):
                if cve.get('id') in ids:
                    save_score(db, cve['id'], cve)
                    ids.remove(cve['id'])
            for cve_id in ids:
                save_score(db, cve_id, None)
        except errors as exc:
            bulk_error(db, ids, exc)
            failures += 1
    print(f'NVD bulk: processed {len(rows)} CVEs; {failures} yearly snapshot failures.')
    return failures
