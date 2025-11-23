import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import os
import pickle

class DeviceClassifierML:
    def __init__(self):
        self.model = None
        self.model_path = 'resources/ml_model.pkl'
        self.is_trained = False
        
    def train_dummy(self):
        """
        Train on a small dummy dataset to initialize the model.
        """
        # Features: [open_port_count, has_iot_port, has_http, has_ssh, vendor_is_known_iot]
        # Labels: 0 = Non-IoT, 1 = IoT
        
        data = [
            [0, 0, 0, 0, 0, 0], # Unknown -> Non-IoT
            [2, 0, 1, 0, 0, 0], # PC with HTTP -> Non-IoT
            [1, 0, 0, 1, 0, 0], # Server with SSH -> Non-IoT
            [3, 1, 1, 0, 1, 1], # Camera (RTSP, HTTP, Vendor) -> IoT
            [1, 1, 0, 0, 1, 1], # Smart Plug (MQTT, Vendor) -> IoT
            [1, 0, 1, 0, 1, 1], # Smart Bulb (HTTP, Vendor) -> IoT
            [5, 0, 1, 1, 0, 0], # Laptop (Many ports) -> Non-IoT
        ]
        
        df = pd.DataFrame(data, columns=['open_port_count', 'has_iot_port', 'has_http', 'has_ssh', 'vendor_is_known_iot', 'label'])
        
        X = df.drop('label', axis=1)
        y = df['label']
        
        self.model = RandomForestClassifier(n_estimators=10, random_state=42)
        self.model.fit(X, y)
        self.is_trained = True
        # self.save_model() # Optional: save to disk
        print("ML Model trained on dummy data.")

    def predict(self, features):
        """
        Predict IoT probability.
        features: dict with keys matching training columns
        """
        if not self.is_trained:
            self.train_dummy()
            
        # Convert dict to DataFrame (single row)
        df = pd.DataFrame([features])
        
        # Ensure column order matches training
        cols = ['open_port_count', 'has_iot_port', 'has_http', 'has_ssh', 'vendor_is_known_iot']
        for c in cols:
            if c not in df.columns:
                df[c] = 0
                
        df = df[cols]
        
        try:
            prob_iot = self.model.predict_proba(df)[0][1]
            return prob_iot
        except Exception as e:
            print(f"Prediction error: {e}")
            return 0.0

# Singleton instance
ml_engine = DeviceClassifierML()
