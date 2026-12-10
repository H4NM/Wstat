"""Download source icons outside Flask; dashboard image URLs always stay local."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import tempfile
from urllib.parse import urlparse

import requests
from storage import ROOT

ICON_DIR = ROOT / 'static' / 'source-icons'


def icon_filename(feed_url):
    host = (urlparse(feed_url).hostname or '').lower()
    return hashlib.sha256(host.encode()).hexdigest()[:24] + '.png'


def download_icon(feed_url, refresh=False):
    path = ICON_DIR / icon_filename(feed_url)
    if path.exists() and not refresh:
        return None
    host = urlparse(feed_url).hostname
    temporary = None
    try:
        with requests.get('https://www.google.com/s2/favicons',
                          params={'domain': host, 'sz': 32}, timeout=(10, 20), stream=True) as response:
            response.raise_for_status()
            chunks, size = [], 0
            for chunk in response.iter_content(16384):
                size += len(chunk)
                if size > 512 * 1024:
                    raise ValueError('Icon exceeds 512 KB')
                chunks.append(chunk)
        content = b''.join(chunks)
        if not content.startswith(b'\x89PNG\r\n\x1a\n'):
            raise ValueError('Icon service did not return a PNG')
        ICON_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=ICON_DIR, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
        temporary.replace(path)
        return None
    except (requests.RequestException, OSError, ValueError) as exc:
        return f'{host}: icon download failed ({type(exc).__name__}); using saved icon or local fallback'
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def cache_icons(db, refresh=False):
    urls = [row['url'] for row in db.execute("SELECT url FROM feeds WHERE enabled=1 AND kind='news'")]
    with ThreadPoolExecutor(max_workers=6) as pool:
        errors = list(pool.map(lambda url: download_icon(url, refresh), urls))
    failures = [error for error in errors if error]
    for error in failures:
        print(error)
    print(f'Source icons: {len(urls) - len(failures)} cached; {len(failures)} unavailable.')
    return len(failures)
