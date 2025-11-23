import unittest
import warnings
import sys
import os
import urllib3

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.fingerprint import get_http_banner

class TestSSLWarning(unittest.TestCase):
    def test_warning_suppression(self):
        # We can't easily mock a real HTTPS request to trigger the warning without a server.
        # But we can check if the warning filter is active.
        
        filters = warnings.filters
        found = False
        for f in filters:
            if f[0] == 'ignore' and f[2] == urllib3.exceptions.InsecureRequestWarning:
                found = True
                break
        
        # Alternatively, urllib3 stores it in its own pool of warnings?
        # Actually urllib3.disable_warnings() calls warnings.simplefilter('ignore', category)
        
        self.assertTrue(found, "InsecureRequestWarning should be ignored")

if __name__ == '__main__':
    unittest.main()
