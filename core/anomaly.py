import numpy as np
from sklearn.ensemble import IsolationForest
import random

class AnomalyDetector:
    def __init__(self):
        # One model per device might be too heavy, so we'll use a generic one for now
        # or retrain on the fly. For this prototype, we'll simulate per-device baselining.
        self.models = {} # mac -> IsolationForest
        self.history = {} # mac -> list of [bytes_in, bytes_out, num_conns]

    def update_telemetry(self, mac, metrics):
        """
        Add new telemetry data for a device.
        metrics: [bytes_in_per_sec, bytes_out_per_sec, num_connections]
        """
        if mac not in self.history:
            self.history[mac] = []
        self.history[mac].append(metrics)
        
        # Keep history size manageable
        if len(self.history[mac]) > 100:
            self.history[mac].pop(0)

    def train(self, mac):
        """
        Train a baseline model for the specific device.
        """
        data = self.history.get(mac, [])
        if len(data) < 10: # Need minimal data points
            return False
            
        clf = IsolationForest(contamination=0.1, random_state=42)
        clf.fit(data)
        self.models[mac] = clf
        return True

    def check_anomaly(self, mac, current_metrics):
        """
        Check if the current metrics are anomalous for this device.
        Returns: (is_anomaly, score)
        """
        if mac not in self.models:
            # Try to train if we have data
            if not self.train(mac):
                return False, 0.0 # Not enough data
        
        clf = self.models[mac]
        # predict returns -1 for outlier, 1 for inlier
        pred = clf.predict([current_metrics])[0]
        
        # decision_function returns negative for outliers (lower = more abnormal)
        score = clf.decision_function([current_metrics])[0]
        
        is_anomaly = (pred == -1)
        return is_anomaly, score

# Singleton for easy access
anomaly_engine = AnomalyDetector()

def simulate_telemetry(device_type="IoT"):
    """
    Generate dummy telemetry data for testing.
    IoT devices usually have low, periodic traffic.
    Non-IoT devices have bursty, high traffic.
    """
    if device_type == "IoT":
        # Low traffic, steady
        bytes_in = random.randint(100, 500)
        bytes_out = random.randint(50, 200)
        conns = random.randint(1, 3)
    else:
        # High traffic, bursty
        bytes_in = random.randint(1000, 50000)
        bytes_out = random.randint(500, 10000)
        conns = random.randint(5, 20)
        
    return [bytes_in, bytes_out, conns]
