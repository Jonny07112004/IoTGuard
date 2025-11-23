import unittest
import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.classifier import classify_device
from core.vuln_checks import check_vulnerabilities, get_risk_score
from core.anomaly import AnomalyDetector
from core.fingerprint import load_oui_db, get_vendor

class TestCoreModules(unittest.TestCase):

    def test_classifier_iot(self):
        """Test that known IoT devices are classified correctly."""
        device = {
            'vendor': 'Raspberry Pi Trading',
            'ports': [22, 1883], # SSH + MQTT
            'hostname': 'raspberrypi'
        }
        cls, conf, reasons = classify_device(device)
        self.assertIn('IoT', cls)
        self.assertGreater(conf, 0.5)

    def test_classifier_non_iot(self):
        """Test that known Non-IoT devices are classified correctly."""
        device = {
            'vendor': 'Dell Inc',
            'ports': [445, 139], # SMB
            'hostname': 'desktop-pc'
        }
        cls, conf, reasons = classify_device(device)
        self.assertIn('Non-IoT', cls)

    def test_vuln_checks_high_risk(self):
        """Test detection of high risk vulnerabilities."""
        device = {
            'ports': [23, 554], # Telnet + RTSP
            'banners': {}
        }
        vulns = check_vulnerabilities(device)
        risk = get_risk_score(vulns)
        
        msgs = [v['msg'] for v in vulns]
        self.assertTrue(any('Telnet' in m for m in msgs))
        self.assertTrue(any('RTSP' in m for m in msgs))
        self.assertGreaterEqual(risk, 6) # Should be high risk

    def test_vuln_checks_safe(self):
        """Test a safe device."""
        device = {
            'ports': [443], # HTTPS only
            'banners': {}
        }
        vulns = check_vulnerabilities(device)
        risk = get_risk_score(vulns)
        self.assertEqual(risk, 0)

    def test_anomaly_detector(self):
        """Test anomaly detection logic."""
        ad = AnomalyDetector()
        mac = "00:11:22:33:44:55"
        
        # Train with "normal" low traffic with some variance
        import random
        for _ in range(50):
            ad.update_telemetry(mac, [
                random.randint(90, 110), 
                random.randint(90, 110), 
                random.randint(1, 3)
            ])
            
        trained = ad.train(mac)
        self.assertTrue(trained)
        
        # Test normal traffic
        is_anom, score = ad.check_anomaly(mac, [100, 100, 2])
        self.assertFalse(is_anom)
        
        # Test massive spike
        is_anom, score = ad.check_anomaly(mac, [50000, 50000, 50])
        self.assertTrue(is_anom)

    def test_oui_lookup(self):
        """Test OUI vendor lookup."""
        # Create a dummy OUI file for testing
        with open('resources/test_oui.csv', 'w') as f:
            f.write("Assignment,Organization Name\n")
            f.write("00:00:00,Test Vendor\n")
            
        load_oui_db('resources/test_oui.csv')
        vendor = get_vendor("00:00:00:11:22:33")
        self.assertEqual(vendor, "Test Vendor")
        
        # Clean up
        try:
            os.remove('resources/test_oui.csv')
        except:
            pass

if __name__ == '__main__':
    unittest.main()
