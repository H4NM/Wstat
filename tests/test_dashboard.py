import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime, timezone

import app
from collect import extract_score, normalize, add_feed, ingest
from storage import connect


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'test.db'
        self.db = connect(True, self.path)
        add_feed(self.db, 'https://example.com/cves', 'cve', 'CVE source')
        add_feed(self.db, 'https://example.com/news', 'news', 'News source')
        self.db.execute('INSERT INTO keywords VALUES (?)', ('IIS',))
        self.stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
        self.db.commit()
        self.client = app.app.test_client()
        self.patcher = patch('app.connect', lambda: connect(path=self.path))
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        self.db.close()
        self.temp.cleanup()

    def entry(self, uid, title, score=9.8, feed=1, stamp=None):
        self.db.execute('''INSERT INTO entries(feed_id,uid,title,link,published,cvss,cve_id)
            VALUES(?,?,?,?,?,?,?)''', (feed, uid, title, 'https://example.com/' + uid, stamp or self.stamp, score, uid if feed == 1 else None))
        if feed == 1 and score is not None:
            self.db.execute('INSERT OR REPLACE INTO cve_scores VALUES(?,?,?,?,?,?,?,NULL)',
                (uid, score, '3.1', 'nvd@nist.gov', 'CVSS:3.1/AV:N', self.stamp, self.stamp))
        self.db.commit()

    def test_keyword_priority_limit_metrics_and_escaping(self):
        self.entry('CVE-2026-10001', 'IIS <script>alert(1)</script>', 7.1)
        for n in range(30): self.entry(f'CVE-2026-{20000+n}', f'Critical issue {n}')
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        text = response.get_data(as_text=True)
        self.assertLess(text.index('IIS &lt;script&gt;'), text.index('Critical issue'))
        self.assertNotIn('<script>alert(1)</script>', text)
        self.assertEqual(text.count('<article class="cve-row'), 25)
        self.assertIn('matched', text)
        self.assertIn('<strong>31</strong>', text)

    def test_news_order_monitor_layout_and_disabled_sources(self):
        self.entry('old', 'Old story', None, 2, '2020-01-01T00:00:00+00:00')
        self.entry('new', 'Latest story', None, 2)
        text = self.client.get('/').get_data(as_text=True)
        self.assertLess(text.index('Latest story'), text.index('Old story'))
        text = self.client.get('/?q=Latest').get_data(as_text=True)
        self.assertIn('Latest story', text)
        self.assertIn('Old story', text)
        self.assertNotIn('<form', text)
        self.assertNotIn('<nav', text)
        self.assertNotIn('<dialog', text)
        self.assertIn('>Nyheter</h2>', text)
        self.db.execute('UPDATE feeds SET enabled=0 WHERE id=2'); self.db.commit()
        self.assertNotIn('Latest story', self.client.get('/').get_data(as_text=True))

    def test_read_only(self):
        db = connect(path=self.path)
        with self.assertRaises(Exception): db.execute('DELETE FROM entries')
        db.close()
        self.assertEqual(self.client.post('/').status_code, 405)

    def test_failure_retains_history(self):
        self.entry('CVE-2026-10001', 'Saved CVE')
        with patch('collect.fetch', side_effect=lambda f: (f, [], 'Unavailable', {}, False)):
            self.assertEqual(ingest(self.db), 2)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM entries').fetchone()[0], 1)
        self.assertEqual(self.db.execute('SELECT error FROM feeds LIMIT 1').fetchone()[0], 'Unavailable')

    def test_score_and_link_handling(self):
        self.assertEqual(extract_score({'summary': '<b>CVSS Score:</b> 9.8'}), 9.8)
        self.assertEqual(extract_score({'cvss_score': '10.0'}), 10)
        self.assertIsNone(extract_score({'title': 'CVE-2026-1234'}))
        entry = normalize({'title': 'Test', 'link': 'javascript:alert(1)'}, {'id': 1, 'kind': 'cve'})
        self.assertEqual(entry[3], '')
        self.assertEqual(entry[6], 1)

    def test_missing_database(self):
        with patch('app.connect', side_effect=__import__('sqlite3').OperationalError('Missing')):
            response = self.client.get('/')
            self.assertEqual(response.status_code, 200)
            self.assertIn(b'Initiera databasen', response.data)

if __name__ == '__main__':
    unittest.main()
