import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Mock PySide6
mock_qt = MagicMock()
class MockWidget:
    def __init__(self):
        pass
    def setLayout(self, layout):
        pass
    def setWindowTitle(self, title):
        pass
mock_qt.QWidget = MockWidget
mock_qt.QVBoxLayout = MagicMock
mock_qt.QListWidget = MagicMock
mock_qt.QTabWidget = MagicMock

class MockButton:
    def __init__(self, text=""):
        self.clicked = MagicMock()
        self.clicked.connect = MagicMock()
    def setEnabled(self, val):
        pass

mock_qt.QPushButton = MockButton
sys.modules['PySide6.QtWidgets'] = mock_qt

# Mock Slot to be a pass-through decorator
def mock_slot(*args, **kwargs):
    def decorator(func):
        return func
    return decorator

mock_core = MagicMock()
mock_core.Slot = mock_slot
sys.modules['PySide6.QtCore'] = mock_core

# Mock matplotlib
sys.modules['matplotlib.backends.backend_qtagg'] = MagicMock()
sys.modules['matplotlib.figure'] = MagicMock()

from ui.main_window import MainWindow

class TestPassiveListUpdate(unittest.TestCase):
    @patch('ui.main_window.init_db')
    @patch('ui.main_window.get_all_devices')
    @patch('ui.main_window.get_local_iface')
    @patch('ui.main_window.PassiveMonitor')
    @patch('ui.main_window.MDNSListener')
    @patch('ui.main_window.get_vendor')
    @patch('ui.main_window.save_device')
    def test_passive_add(self, mock_save, mock_vendor, mock_mdns, mock_passive, mock_iface, mock_get_all, mock_init):
        # Setup
        mock_iface.return_value = ("eth0", "192.168.1.5", "255.255.255.0")
        mock_get_all.return_value = []
        mock_vendor.return_value = "TestVendor"
        
        window = MainWindow()
        # Mock dashboard widget
        window.dashboard_widget = MagicMock()
        window.add_device_to_list = MagicMock()
        
        # Simulate passive detection
        print(f"Type: {type(window.scanned_devices)}")
        print(f"Content: {window.scanned_devices}")
        print(f"Before: {len(window.scanned_devices)}")
        window.on_passive_device_found("192.168.1.100", "AA:BB:CC:DD:EE:FF", 100)
        print(f"After: {len(window.scanned_devices)}")
        
        # Verify
        self.assertEqual(len(window.scanned_devices), 1)
        self.assertEqual(window.scanned_devices[0]['ip'], "192.168.1.100")
        self.assertEqual(window.scanned_devices[0]['vendor'], "TestVendor")
        
        window.add_device_to_list.assert_called_once()
        mock_save.assert_called_once()

if __name__ == '__main__':
    unittest.main()
