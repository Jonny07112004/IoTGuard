import sqlite3
import json
import os
import numpy as np
from datetime import datetime

class NumpyEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, np.integer):
            return int(obj)
        if isinstance(obj, np.floating):
            return float(obj)
        if isinstance(obj, np.ndarray):
            return obj.tolist()
        if isinstance(obj, np.bool_):
            return bool(obj)
        return super(NumpyEncoder, self).default(obj)

DB_PATH = 'iotguard.db'

def init_db():
    """
    Initialize the database tables.
    """
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    # Device Table
    # We store complex fields (ports, banners, etc.) as JSON strings
    c.execute('''
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            ip TEXT,
            hostname TEXT,
            vendor TEXT,
            first_seen TIMESTAMP,
            last_seen TIMESTAMP,
            classification TEXT,
            confidence REAL,
            risk_score INTEGER,
            data_json TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

def save_device(device):
    """
    Upsert a device into the database.
    """
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    now = datetime.now()
    
    # Check if exists to preserve first_seen
    c.execute("SELECT first_seen FROM devices WHERE mac = ?", (device['mac'],))
    row = c.fetchone()
    
    if row:
        first_seen = row[0]
    else:
        first_seen = now
        
    # Serialize complex data
    data_json = json.dumps({
        'ports': device.get('ports', []),
        'banners': device.get('banners', {}),
        'vulns': device.get('vulns', []),
        'reasons': device.get('reasons', []),
        'is_anomaly': device.get('is_anomaly', False),
        'anomaly_score': device.get('anomaly_score', 0.0)
    }, cls=NumpyEncoder)
    
    c.execute('''
        INSERT OR REPLACE INTO devices 
        (mac, ip, hostname, vendor, first_seen, last_seen, classification, confidence, risk_score, data_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        device['mac'],
        device['ip'],
        device.get('hostname', 'Unknown'),
        device.get('vendor', 'Unknown'),
        first_seen,
        now,
        device.get('classification', 'Unknown'),
        device.get('confidence', 0.0),
        device.get('risk_score', 0),
        data_json
    ))
    
    conn.commit()
    conn.close()

def get_all_devices():
    """
    Retrieve all devices from the database.
    """
    if not os.path.exists(DB_PATH):
        return []
        
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    
    c.execute("SELECT * FROM devices ORDER BY last_seen DESC")
    rows = c.fetchall()
    
    devices = []
    for row in rows:
        d = dict(row)
        # Deserialize JSON
        if d['data_json']:
            try:
                extra = json.loads(d['data_json'])
                d.update(extra)
            except:
                pass
        del d['data_json']
        devices.append(d)
        
    conn.close()
    return devices
