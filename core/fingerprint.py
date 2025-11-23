import csv
import os
import requests
import socket
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

OUI_DB = {}

def load_oui_db(path='resources/oui.csv'):
    """
    Load OUI database from CSV file.
    Format: Assignment,Organization Name
    """
    global OUI_DB
    if not os.path.exists(path):
        print(f"OUI DB not found at {path}")
        return

    try:
        with open(path, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            next(reader, None) # Skip header
            for row in reader:
                if len(row) >= 2:
                    mac_prefix = row[0].replace(':', '').replace('-', '').upper()
                    vendor = row[1].strip()
                    OUI_DB[mac_prefix] = vendor
    except Exception as e:
        print(f"Error loading OUI DB: {e}")

def get_vendor(mac):
    """
    Lookup vendor by MAC address.
    """
    if not OUI_DB:
        load_oui_db()
    
    clean_mac = mac.replace(':', '').replace('-', '').upper()
    
    # Try 24-bit OUI (first 6 chars)
    prefix = clean_mac[:6]
    if prefix in OUI_DB:
        return OUI_DB[prefix]
    
    # TODO: Handle longer prefixes (CID) if needed
    return "Unknown"

def get_http_banner(ip, port=80, timeout=2):
    """
    Attempt to grab HTTP Server header.
    """
    try:
        protocol = "https" if port == 443 else "http"
        url = f"{protocol}://{ip}:{port}"
        response = requests.head(url, timeout=timeout, verify=False)
        server = response.headers.get('Server')
        if server:
            return server
        return None
    except:
        return None

def get_hostname(ip):
    """
    Perform reverse DNS lookup.
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return None
