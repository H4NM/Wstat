import unittest
from unittest.mock import Mock, patch

from collect import fetch


class FeedTransportTests(unittest.TestCase):
    feed = {'id': 1, 'kind': 'news', 'url': 'https://www.bleepingcomputer.com/feed/',
            'etag': 'saved-tag', 'modified': None}

    def test_browser_retry_on_bleepingcomputer_403(self):
        blocked = Mock(status_code=403)
        browser = Mock(status_code=200, headers={})
        browser.iter_content.return_value = [b'''<?xml version="1.0"?><rss version="2.0"><channel>
            <title>BleepingComputer</title><link>https://www.bleepingcomputer.com/</link>
            <description>News</description><item><title>A story</title>
            <link>https://www.bleepingcomputer.com/news/story/</link></item></channel></rss>''']
        with patch('collect.requests.get', return_value=blocked), patch('curl_cffi.requests.get', return_value=browser) as get:
            _, entries, error, _, _ = fetch(self.feed)
        self.assertIsNone(error)
        self.assertEqual(len(entries), 1)
        options = get.call_args.kwargs
        self.assertEqual(options['impersonate'], 'chrome')
        self.assertNotIn('User-Agent', options['headers'])
        self.assertEqual(options['headers']['If-None-Match'], 'saved-tag')
        blocked.close.assert_called()
        browser.close.assert_called_once()

    def test_no_retry_for_other_hosts(self):
        blocked = Mock(status_code=403)
        blocked.raise_for_status.side_effect = ValueError('Forbidden')
        feed = dict(self.feed, url='https://example.com/feed')
        with patch('collect.requests.get', return_value=blocked), patch('curl_cffi.requests.get') as get:
            self.assertIsNotNone(fetch(feed)[2])
            get.assert_not_called()

    def test_not_modified_does_not_retry(self):
        cached = Mock(status_code=304)
        with patch('collect.requests.get', return_value=cached), patch('curl_cffi.requests.get') as get:
            result = fetch(self.feed)
            self.assertTrue(result[4])
            self.assertIsNone(result[2])
            get.assert_not_called()
        cached.close.assert_called_once()
