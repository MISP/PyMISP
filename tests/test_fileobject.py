#!/usr/bin/env python

from __future__ import annotations

import unittest
import json
from io import BytesIO
from unittest.mock import patch
from pymisp.tools import FileObject, make_binary_objects
from pymisp.tools.create_misp_object import HAS_LIEF
from pymisp.tools.fileobject import HAS_MAGIC
import pathlib


class TestFileObject(unittest.TestCase):
    @unittest.skipUnless(HAS_MAGIC, "requires the fileobjects extra (libmagic)")
    def test_mimeType(self) -> None:
        file_object = FileObject(filepath=pathlib.Path(__file__))
        attributes = json.loads(file_object.to_json())['Attribute']
        mime = next(attr for attr in attributes if attr['object_relation'] == 'mimetype')
        # was "Python script, ASCII text executable"
        # libmagic on linux: 'text/x-python'
        # libmagic on os x:  'text/x-script.python'
        self.assertEqual(mime['value'][:7], 'text/x-')
        self.assertEqual(mime['value'][-6:], 'python')

    @unittest.skipUnless(HAS_LIEF, "requires the fileobjects extra (lief)")
    def test_lief_error_is_logged(self) -> None:
        import lief
        error = lief.lief_errors.file_error
        with (patch('lief.parse', return_value=error),
              patch('pymisp.tools.create_misp_object.logger') as logger):
            make_binary_objects(pseudofile=BytesIO(b'not a binary'), filename='test.bin')
        logger.warning.assert_called_once_with(f'Got an error parsing the file: {error}')
