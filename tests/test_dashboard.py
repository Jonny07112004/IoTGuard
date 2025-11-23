import unittest
from unittest.mock import MagicMock
import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Mock PySide6 and matplotlib before importing dashboard
mock_qt = MagicMock()
class MockWidget:
    def __init__(self):
        pass
    def setLayout(self, layout):
        pass
mock_qt.QWidget = MockWidget
mock_qt.QVBoxLayout = MagicMock
sys.modules['PySide6.QtWidgets'] = mock_qt

sys.modules['matplotlib.backends.backend_qtagg'] = MagicMock()
sys.modules['matplotlib.figure'] = MagicMock()

from ui.dashboard import DashboardWidget

class TestDashboard(unittest.TestCase):
    def test_update_stats(self):
        # Setup
        widget = DashboardWidget()
        
        # Test updates
        widget.update_stats('192.168.1.10', 100)
        widget.update_stats('192.168.1.10', 50)
        widget.update_stats('192.168.1.20', 200)
        
        # Verify aggregation
        self.assertEqual(widget.traffic_data['192.168.1.10'], 150)
        self.assertEqual(widget.traffic_data['192.168.1.20'], 200)
        
        # Verify drawing was called
        self.assertTrue(widget.canvas.draw.called)

if __name__ == '__main__':
    unittest.main()
