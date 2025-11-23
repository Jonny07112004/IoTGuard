import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Mock PySide6
mock_qt = MagicMock()
class MockThread:
    def __init__(self):
        self.finished = MagicMock()
        self.finished.emit = MagicMock()
    def start(self):
        self.run()
mock_qt.QThread = MockThread
mock_qt.Signal = MagicMock()
sys.modules['PySide6.QtCore'] = mock_qt
sys.modules['PySide6.QtWidgets'] = MagicMock()

# Mock matplotlib
sys.modules['matplotlib.backends.backend_qtagg'] = MagicMock()
sys.modules['matplotlib.figure'] = MagicMock()

from ui.main_window import DeviceScannerWorker

class TestDeviceScanner(unittest.TestCase):
    @patch('ui.main_window.resolve_hostname')
    @patch('ui.main_window.scan_ports')
    @patch('ui.main_window.get_vendor')
    @patch('ui.main_window.classify_device')
    @patch('ui.main_window.get_os_info')
    @patch('ui.main_window.check_vulnerabilities')
    def test_worker_run(self, mock_vulns, mock_os, mock_classify, mock_vendor, mock_ports, mock_resolve):
        # Setup mocks
        mock_resolve.return_value = "TestHost"
        mock_ports.return_value = [80]
        mock_vendor.return_value = "TestVendor"
        mock_classify.return_value = ("IoT", 0.9, [])
        mock_os.return_value = "Linux"
        mock_vulns.return_value = []
        
        worker = DeviceScannerWorker("192.168.1.100", "AA:BB:CC:DD:EE:FF")
        worker.finished = MagicMock()
        
        # Run
        worker.run()
        
        # Verify
        worker.finished.emit.assert_called_once()
        args = worker.finished.emit.call_args[0][0]
        self.assertEqual(args['ip'], "192.168.1.100")
        self.assertEqual(args['hostname'], "TestHost")
        self.assertEqual(args['classification'], "IoT")

if __name__ == '__main__':
    unittest.main()
