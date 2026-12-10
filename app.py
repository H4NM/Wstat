"""Read-only Flask dashboard. Run collect.py separately to refresh data."""
from datetime import datetime, timezone
import sqlite3
import re
from flask import Flask, render_template, url_for
from storage import connect
from icons import ICON_DIR, icon_filename

app = Flask(__name__)


def relative(value):
    if not value:
        return 'Aldrig'
    try:
        seconds = (datetime.now(timezone.utc) - datetime.fromisoformat(value)).total_seconds()
        if seconds < 0: return 'Just nu'
        if seconds < 60: return 'Just nu'
        if seconds < 3600: return f'för {int(seconds // 60)} min sedan'
        if seconds < 86400: return f'för {int(seconds // 3600)} tim sedan'
        days = int(seconds // 86400)
        return f'för {days} {"dag" if days == 1 else "dagar"} sedan'
    except (ValueError, TypeError):
        return 'Okänd'

app.jinja_env.filters['relative'] = relative


def cve_title(title, cve_id):
    if not cve_id:
        return title
    # Strip only a leading duplicate ID and separator, preserving the stored title.
    return re.sub(r'^\s*' + re.escape(cve_id) + r'\b\s*(?:[-–—:]\s*)?', '', title, count=1, flags=re.I).strip() or title


app.jinja_env.filters['cve_title'] = cve_title


def source_icon(feed_url):
    filename = icon_filename(feed_url)
    if (ICON_DIR / filename).is_file():
        return url_for('static', filename='source-icons/' + filename)
    return url_for('static', filename='source-fallback.svg')


@app.get('/')
def dashboard():
    now = datetime.now(timezone.utc)
    context = dict(cves=[], news=[], metrics=[0, 0, 0], db_ready=True)
    try:
        db = connect()
    except sqlite3.OperationalError:
        context['db_ready'] = False
        return render_template('dashboard.html', **context)
    try:
        keywords = [r[0] for r in db.execute('SELECT keyword FROM keywords ORDER BY keyword')]
        cve_sql = '''WITH candidates AS (
            SELECT e.*, f.name source_name, s.score official_score,
            s.version cvss_version, s.source cvss_source, s.retrieved_at score_retrieved_at,
            s.error score_error,
            ROW_NUMBER() OVER (PARTITION BY COALESCE(e.cve_id, CAST(e.id AS TEXT)) ORDER BY e.published DESC, e.id DESC) rn
            FROM entries e JOIN feeds f ON f.id=e.feed_id
            LEFT JOIN cve_scores s ON s.cve_id=e.cve_id
            WHERE f.enabled=1 AND f.kind='cve')
            SELECT * FROM candidates WHERE rn=1'''
        cves = [dict(r) for r in db.execute(cve_sql)]
        metrics = [sum(1 for c in cves if not c['timestamp_inferred'] and start <= c['published'] <= now.isoformat())
                   for start in [now.strftime('%Y-%m-%d'), now.strftime('%Y-%m-01'), now.strftime('%Y-01-01')]]
        for cve in cves:
            cve['cvss'] = cve['official_score']
            cve['matches'] = [k for k in keywords if k.casefold() in cve['title'].casefold()]
        cves.sort(key=lambda c: (bool(c['matches']), c['cvss'] if c['cvss'] is not None else -1, c['published']), reverse=True)
        news = [dict(r) for r in db.execute('''SELECT e.*, f.name source_name, f.url source_url
            FROM entries e JOIN feeds f ON f.id=e.feed_id
            WHERE f.enabled=1 AND f.kind='news'
            ORDER BY e.published DESC,e.id DESC LIMIT 40''')]
        for item in news:
            item['source_icon'] = source_icon(item['source_url'])
        context.update(cves=cves[:25], news=news, metrics=metrics)
    finally:
        db.close()
    return render_template('dashboard.html', **context)


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000)
