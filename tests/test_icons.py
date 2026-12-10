import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests
import app
from icons import download_icon, icon_filename


class IconTests(unittest.TestCase):
    url = 'https://example.com/feed.xml'

    def test_download_saved_locally_and_reused(self):
        content = b'\x89PNG\r\n\x1a\nexample'
        response = Mock()
        response.iter_content.return_value = [content]
        context = Mock()
        context.__enter__ = Mock(return_value=response)
        context.__exit__ = Mock(return_value=False)
        with tempfile.TemporaryDirectory() as directory:
            with patch('icons.ICON_DIR', Path(directory)), patch('icons.requests.get', return_value=context) as get:
                self.assertIsNone(download_icon(self.url))
                self.assertIsNone(download_icon(self.url))
                get.assert_called_once()
                path = Path(directory) / icon_filename(self.url)
                self.assertEqual(path.read_bytes(), content)
                with patch('app.ICON_DIR', Path(directory)), app.app.test_request_context('/'):
                    self.assertTrue(app.source_icon(self.url).startswith('/static/source-icons/'))
                with patch('icons.requests.get', side_effect=requests.ConnectionError):
                    self.assertIsNotNone(download_icon(self.url, refresh=True))
                self.assertEqual(path.read_bytes(), content)

    def test_missing_icons_use_local_fallback(self):
        with tempfile.TemporaryDirectory() as directory, patch('app.ICON_DIR', Path(directory)), app.app.test_request_context('/'):
            self.assertEqual(app.source_icon(self.url), '/static/source-fallback.svg')
