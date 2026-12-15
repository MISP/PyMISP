#!/usr/bin/env python

from __future__ import annotations

import json
import unittest

# URLObject is only exported when pyfaup-rs (the url extra) or the
# publicsuffixlist fallback is installed.
try:
    from pymisp.tools import URLObject
    HAS_URL_EXTRA = True
except ImportError:
    HAS_URL_EXTRA = False


@unittest.skipUnless(HAS_URL_EXTRA, "requires the url extra")
class TestURLObject(unittest.TestCase):

    def test_ip_as_host(self) -> None:
        # An IP address has no domain: the object must not get a domain attribute
        obj = URLObject('http://192.0.2.10/x')
        attributes = json.loads(obj.to_json())['Attribute']
        self.assertEqual([(attr['object_relation'], attr['value']) for attr in attributes],
                         [('url', 'http://192.0.2.10/x'), ('host', '192.0.2.10')])

    def test_generate_all(self) -> None:
        obj = URLObject('https://www.example.com/p', generate_all=True)
        attributes = json.loads(obj.to_json())['Attribute']
        values = {attr['object_relation']: attr['value'] for attr in attributes}
        self.assertEqual(values['host'], 'www.example.com')
        self.assertEqual(values['domain'], 'example.com')
        self.assertEqual(values['subdomain'], 'www')
        self.assertEqual(values['tld'], 'com')
