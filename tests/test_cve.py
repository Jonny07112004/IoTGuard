import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.vuln_checks import check_vulnerabilities

class TestCVELookup(unittest.TestCase):
    @patch('core.vuln_checks.requests.get')
    def test_cve_lookup(self, mock_get):
        # Setup mock response
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "results": [
                {
                    "id": "CVE-2021-41773",
                    "cvss": 7.5,
                    "summary": "A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49."
                }
            ]
        }
        mock_get.return_value = mock_response
        
        device_info = {
            "ports": [80],
            "banners": {80: "Apache/2.4.49"}
        }
        
        vulns = check_vulnerabilities(device_info)
        
        # Verify CVE found
        found_cve = False
        for v in vulns:
            if "CVE-2021-41773" in v['msg']:
                found_cve = True
                break
        
        self.assertTrue(found_cve, "CVE-2021-41773 not found in vulnerabilities")

if __name__ == '__main__':
    unittest.main()
