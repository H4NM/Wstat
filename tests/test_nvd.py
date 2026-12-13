import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests
from nvd import enrich, select_metric
from storage import connect


def metric(score=9.8, source='nvd@nist.gov', version='3.1', kind='Primary'):
    return {'source': source, 'type': kind, 'cvssData': {
        'baseScore': score, 'version': version, 'vectorString': f'CVSS:{version}/AV:N'}}


class NvdTests(unittest.TestCase):
    def test_version_and_author_preference(self):
        cve = {'metrics': {'cvssMetricV31': [metric(10, 'vendor@example.com'), metric(9.8)],
                           'cvssMetricV40': [metric(8.7, 'vendor@example.com', '4.0')]}}
        self.assertEqual(select_metric(cve)[:3], (8.7, '4.0', 'vendor@example.com'))
        del cve['metrics']['cvssMetricV40']
        self.assertEqual(select_metric(cve)[:3], (9.8, '3.1', 'nvd@nist.gov'))

    def test_missing_invalid_and_rejected_scores(self):
        self.assertIsNone(select_metric({'metrics': {}}))
        self.assertIsNone(select_metric({'metrics': {'cvssMetricV31': [metric(11), metric(True), metric(float('nan'))]}}))
        self.assertIsNone(select_metric({'vulnStatus': 'Rejected', 'metrics': {'cvssMetricV31': [metric()]}}))

    def test_cache_retry_and_failure_preservation(self):
        with tempfile.TemporaryDirectory() as directory:
            db = connect(True, Path(directory) / 'test.db')
            db.execute("INSERT INTO feeds(url,name,kind) VALUES('https://example.com','CVE','cve')")
            db.execute("INSERT INTO entries(feed_id,uid,title,link,published,cve_id) VALUES(1,'id','Test','','2026-01-01','CVE-2026-12345')")
            db.commit()
            response = Mock()
            response.json.return_value = {'vulnerabilities': [{'cve': {'id': 'CVE-2026-12345', 'metrics': {'cvssMetricV31': [metric()]}}}]}
            with patch('nvd.requests.get', return_value=response) as get:
                self.assertEqual(enrich(db), 0)
                self.assertEqual(enrich(db), 0)
                self.assertEqual(get.call_count, 1)
            row = db.execute('SELECT * FROM cve_scores').fetchone()
            self.assertEqual(row['score'], 9.8)
            self.assertEqual(row['source'], 'nvd@nist.gov')
            self.assertEqual(db.execute('SELECT cvss FROM entries').fetchone()[0], 9.8)
            db.execute("UPDATE cve_scores SET checked_at='2000-01-01'"); db.commit()
            with patch('nvd.requests.get', side_effect=requests.ConnectionError):
                self.assertEqual(enrich(db), 1)
            row = db.execute('SELECT * FROM cve_scores').fetchone()
            self.assertEqual(row['score'], 9.8)
            self.assertIsNotNone(row['error'])
            self.assertEqual(db.execute('SELECT cvss FROM entries').fetchone()[0], 9.8)
            db.execute("UPDATE cve_scores SET checked_at='2000-01-01'")
            response.json.return_value = {'vulnerabilities': []}
            with patch('nvd.requests.get', return_value=response):
                self.assertEqual(enrich(db), 0)
            self.assertIsNone(db.execute('SELECT cvss FROM entries').fetchone()[0])
            db.close()

    def test_malformed_or_mismatched_response_preserves_score(self):
        cve_id = 'CVE-2026-12345'
        with tempfile.TemporaryDirectory() as directory:
            db = connect(True, Path(directory) / 'test.db')
            db.execute("INSERT INTO feeds(url,name,kind) VALUES('https://example.com','CVE','cve')")
            db.execute("INSERT INTO entries(feed_id,uid,title,link,published,cve_id) VALUES(1,'id','Test','','2026-01-01',?)", (cve_id,))
            db.execute("INSERT INTO cve_scores(cve_id,score,checked_at) VALUES(?,9.8,'2000-01-01')", (cve_id,))
            for payload in (
                [], {'vulnerabilities': [{}]}, {'vulnerabilities': [{'cve': {'id': 'CVE-2026-1000'}}]},
                {'vulnerabilities': [{'cve': {'id': cve_id, 'metrics': {'cvssMetricV31': [None]}}}]},
            ):
                with self.subTest(payload=payload), patch('nvd.requests.get') as lookup:
                    db.execute("UPDATE cve_scores SET checked_at='2000-01-01'")
                    lookup.return_value.json.return_value = payload
                    self.assertEqual(enrich(db), 1)
                    score, error = db.execute('SELECT score,error FROM cve_scores').fetchone()
                    self.assertEqual(score, 9.8)
                    self.assertTrue(error)
            db.close()

    def test_unscored_response_is_cached_as_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            db = connect(True, Path(directory) / 'test.db')
            db.execute("INSERT INTO feeds(url,name,kind) VALUES('https://example.com','CVE','cve')")
            db.execute("INSERT INTO entries(feed_id,uid,title,link,published,cve_id) VALUES(1,'id','Test','','2026-01-01','CVE-2026-12345')")
            db.commit()
            response = Mock()
            response.json.return_value = {'vulnerabilities': []}
            with patch('nvd.requests.get', return_value=response) as get:
                enrich(db); enrich(db)
                self.assertEqual(get.call_count, 1)
            self.assertIsNone(db.execute('SELECT score FROM cve_scores').fetchone()[0])
            db.close()


class BulkNvdTests(unittest.TestCase):
    def test_multiple_cves_use_bulk_and_year_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            db = connect(True, Path(directory) / 'test.db')
            db.execute("INSERT INTO feeds(url,name,kind) VALUES('https://example.com','CVE','cve')")
            for cve_id in ('CVE-2026-12345', 'CVE-2025-12345', 'CVE-2025-12346'):
                db.execute("INSERT INTO entries(feed_id,uid,title,link,published,cve_id) VALUES(1,?,'Test','','2026-01-01',?)", (cve_id, cve_id))
            db.commit()
            def snapshot(key, cache_dir):
                ids = ['CVE-2026-12345'] if key == 'modified' else ['CVE-2025-12345']
                return [{'cve': {'id': cve_id, 'metrics': {'cvssMetricV31': [metric()]}}} for cve_id in ids]
            with patch('nvd.load_snapshot', side_effect=snapshot) as load, patch('nvd.requests.get') as api:
                self.assertEqual(enrich(db), 0)
                self.assertEqual([call.args[0] for call in load.call_args_list], ['modified', '2025'])
                api.assert_not_called()
            self.assertEqual(db.execute('SELECT COUNT(*) FROM entries WHERE cvss=9.8').fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM cve_scores WHERE score=9.8').fetchone()[0], 2)
            self.assertIsNone(db.execute("SELECT score FROM cve_scores WHERE cve_id='CVE-2025-12346'").fetchone()[0])
            with patch('nvd.load_snapshot') as load:
                self.assertEqual(enrich(db), 0)
                load.assert_not_called()
            db.close()

    def test_bulk_failure_preserves_existing_scores(self):
        from nvd import enrich_bulk
        with tempfile.TemporaryDirectory() as directory:
            db = connect(True, Path(directory) / 'test.db')
            db.execute("INSERT INTO cve_scores VALUES('CVE-2026-12345',9.8,'3.1','nvd@nist.gov','vector','2000-01-01','2000-01-01',NULL)")
            db.commit()
            with patch('nvd.load_snapshot', side_effect=requests.ConnectionError):
                self.assertEqual(enrich_bulk(db, [{'cve_id': 'CVE-2026-12345'}, {'cve_id': 'CVE-2026-12346'}]), 1)
            self.assertEqual(db.execute("SELECT score FROM cve_scores WHERE cve_id='CVE-2026-12345'").fetchone()[0], 9.8)
            db.close()

    def test_partial_year_failure_marks_only_unresolved_ids(self):
        from nvd import enrich_bulk

        saved, pending = 'CVE-2026-1234', 'CVE-2026-1235'
        records = [{'cve': {'id': saved, 'metrics': {'cvssMetricV31': [metric()]}}}, None]
        with tempfile.TemporaryDirectory() as directory:
            db = connect(True, Path(directory) / 'test.db')
            with patch('nvd.load_snapshot', side_effect=[[], records]):
                self.assertEqual(enrich_bulk(db, [{'cve_id': saved}, {'cve_id': pending}]), 1)
            rows = db.execute('SELECT score,error FROM cve_scores ORDER BY cve_id').fetchall()
            self.assertEqual(tuple(rows[0]), (9.8, None))
            self.assertTrue(rows[1]['error'])
            db.close()

    def test_snapshot_checksum_and_disk_cache(self):
        import gzip
        import hashlib
        import json
        from nvd import load_snapshot, decode_snapshot
        raw = json.dumps({'vulnerabilities': [{'cve': {'id': 'CVE-2026-12345'}}]}).encode()
        checksum = hashlib.sha256(raw).hexdigest()
        compressed = gzip.compress(raw)
        metadata = Mock(text='sha256:' + checksum)
        archive = Mock()
        archive.iter_content.return_value = [compressed]
        context = Mock()
        context.__enter__ = Mock(return_value=archive)
        context.__exit__ = Mock(return_value=False)
        with tempfile.TemporaryDirectory() as directory:
            with patch('nvd.requests.get', side_effect=[metadata, context]) as get:
                records = load_snapshot('modified', Path(directory))
                self.assertEqual(records[0]['cve']['id'], 'CVE-2026-12345')
                self.assertEqual(load_snapshot('modified', Path(directory)), records)
                self.assertEqual(get.call_count, 2)
            with self.assertRaises(ValueError):
                decode_snapshot(compressed, '0' * 64)
