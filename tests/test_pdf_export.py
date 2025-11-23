import unittest
import os
import sys

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from reports.exporter import export_to_pdf

class TestPDFExport(unittest.TestCase):
    def test_export(self):
        devices = [
            {
                "ip": "192.168.1.10",
                "mac": "00:11:22:33:44:55",
                "hostname": "SmartBulb",
                "vendor": "Tuya",
                "classification": "IoT",
                "confidence": 0.9,
                "risk_score": 8,
                "vulns": [{"severity": "High", "msg": "Default credentials"}]
            },
            {
                "ip": "192.168.1.20",
                "mac": "AA:BB:CC:DD:EE:FF",
                "hostname": "My-PC",
                "vendor": "Dell",
                "classification": "Desktop",
                "confidence": 0.95,
                "risk_score": 2,
                "vulns": []
            }
        ]
        
        filename = "test_report.pdf"
        if os.path.exists(filename):
            os.remove(filename)
            
        success, msg = export_to_pdf(devices, filename)
        
        self.assertTrue(success, f"Export failed: {msg}")
        self.assertTrue(os.path.exists(filename), "PDF file not created")
        
        # Cleanup
        if os.path.exists(filename):
            os.remove(filename)

if __name__ == '__main__':
    unittest.main()
