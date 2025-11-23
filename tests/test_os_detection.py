import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.discovery import get_os_info

class TestOSDetection(unittest.TestCase):
    @patch('core.discovery.nmap.PortScanner')
    def test_nmap_success(self, mock_nmap):
        # Setup mock for Nmap success
        scanner = MagicMock()
        mock_nmap.return_value = scanner
        scanner.all_hosts.return_value = ['192.168.1.10']
        scanner.__getitem__.return_value = {
            'osmatch': [{'name': 'Linux 5.4', 'accuracy': '100'}]
        }
        
        result = get_os_info('192.168.1.10')
        self.assertEqual(result, "Linux 5.4 (100%)")

    @patch('core.discovery.nmap.PortScanner')
    @patch('core.discovery.sr1')
    def test_nmap_fail_scapy_linux(self, mock_sr1, mock_nmap):
        # Setup mock for Nmap failure
        mock_nmap.side_effect = Exception("Nmap not found")
        
        # Setup mock for Scapy (Linux TTL)
        mock_resp = MagicMock()
        mock_resp.ttl = 64
        mock_sr1.return_value = mock_resp
        
        result = get_os_info('192.168.1.10')
        self.assertEqual(result, "Linux/Unix (TTL=64)")

    @patch('core.discovery.nmap.PortScanner')
    @patch('core.discovery.sr1')
    def test_nmap_fail_scapy_windows(self, mock_sr1, mock_nmap):
        # Setup mock for Nmap failure
        mock_nmap.side_effect = Exception("Nmap not found")
        
        # Setup mock for Scapy (Windows TTL)
        mock_resp = MagicMock()
        mock_resp.ttl = 128
        mock_sr1.return_value = mock_resp
        
        result = get_os_info('192.168.1.10')
        self.assertEqual(result, "Windows (TTL=128)")

if __name__ == '__main__':
    unittest.main()
