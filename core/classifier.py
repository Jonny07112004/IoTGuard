
IOT_VENDORS = [
    "Raspberry Pi", "Espressif", "Nest", "Ring", "Wyze", "Tuya", 
    "Sonos", "Philips Lighting", "Belkin", "TP-Link"
]

NON_IOT_VENDORS = [
    "Apple", "Dell", "Intel", "Microsoft", "HP", "Lenovo"
]

IOT_PORTS = [1883, 554, 8883] # MQTT, RTSP
COMMON_PORTS = [80, 443, 22]

from core.ml_model import ml_engine

def classify_device(device_info):
    """
    Classify a device as 'IoT' or 'Non-IoT' based on rules.
    Returns: (classification, confidence, reasons)
    """
    score = 0 # Positive = IoT, Negative = Non-IoT
    reasons = []
    
    vendor = device_info.get('vendor', 'Unknown')
    ports = device_info.get('ports', [])
    hostname = device_info.get('hostname', '').lower()
    
    # 1. Vendor Checks
    for v in IOT_VENDORS:
        if v.lower() in vendor.lower():
            score += 3
            reasons.append(f"Vendor is {v}")
            
    for v in NON_IOT_VENDORS:
        if v.lower() in vendor.lower():
            score -= 2
            reasons.append(f"Vendor is {v}")

    # 2. Port Checks
    for p in ports:
        if p in IOT_PORTS:
            score += 2
            reasons.append(f"Open IoT port {p}")
    
    # 3. Hostname Checks
    if any(x in hostname for x in ['esp', 'cam', 'smart', 'iot', 'bulb', 'plug']):
        score += 2
        reasons.append(f"Hostname hint '{hostname}'")

        reasons.append(f"Hostname hint '{hostname}'")

    # 4. ML Prediction
    features = {
        'open_port_count': len(ports),
        'has_iot_port': 1 if any(p in IOT_PORTS for p in ports) else 0,
        'has_http': 1 if 80 in ports or 8080 in ports else 0,
        'has_ssh': 1 if 22 in ports else 0,
        'vendor_is_known_iot': 1 if any(v.lower() in vendor.lower() for v in IOT_VENDORS) else 0
    }
    ml_prob = ml_engine.predict(features)
    
    # Combine Scores (Simple Logic)
    # If ML is very confident (>0.8), use it. Else use rules.
    
    classification = "Unknown"
    confidence = 0.0
    
    if ml_prob > 0.7:
        classification = "IoT (ML)"
        confidence = ml_prob
        reasons.append(f"ML Model High Confidence ({int(ml_prob*100)}%)")
    elif ml_prob < 0.3 and score < 0:
         classification = "Non-IoT (ML)"
         confidence = 1.0 - ml_prob
         reasons.append(f"ML Model High Confidence Non-IoT")
    else:
        # Fallback to rules
        if score >= 2:
            classification = "IoT (Rule)"
            confidence = min(0.5 + (score * 0.1), 0.99)
        elif score <= -2:
            classification = "Non-IoT (Rule)"
            confidence = min(0.5 + (abs(score) * 0.1), 0.99)
        else:
            classification = "Uncertain"
            confidence = 0.3
            
    return classification, confidence, reasons
