import unittest
import app
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

class AuditTests(unittest.TestCase):
    def test_demonstrations(self):
        scores=[app.score(app.audit(*app.demo(mode))) for mode in app.MODES]
        self.assertEqual(scores,[100,84,0])
    def test_sensitive_controls(self):
        codes={row['control'] for row in app.audit(*app.demo('risky'))}
        self.assertTrue({'ROOT-OVERRIDE','PRIVILEGED','SENSITIVE-MOUNT','PORT-BIND','CAPS','LIMITS','NNP'}<=codes)
    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            app.audit('[]','FROM alpine:3.23')
    def test_exports(self):
        self.assertEqual(json.loads(app.view('/export.json',{},False)[2]),[])
        self.assertIn('PRIVILEGED',app.view('/export.csv',{'mode':'risky'},False)[2])
