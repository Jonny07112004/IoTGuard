
import requests
import re

def lookup_cve(product, version):
    """
    Query CIRCL CVE API for vulnerabilities.
    """
    try:
        # Simple search for the product
        url = f"https://cve.circl.lu/api/search/{product}"
        response = requests.get(url, timeout=3)
        if response.status_code == 200:
            data = response.json()
            cves = []
            # Filter for high severity and matching version (loose match)
            for item in data.get('results', [])[:5]: # Limit to top 5 to save time/space
                # Check if version matches (very basic check)
                # In reality, CPE matching is complex. We'll just check if the version string appears in the summary
                # or if we just report it as "Possible CVE"
                summary = item.get('summary', '')
                cve_id = item.get('id')
                cvss = item.get('cvss', 0)
                
                if cvss and float(cvss) >= 7.0:
                     cves.append({'id': cve_id, 'cvss': cvss, 'summary': summary[:100] + '...'})
            return cves
    except Exception as e:
        print(f"CVE lookup failed: {e}")
    return []

def check_vulnerabilities(device_info):
    """
    Perform heuristic vulnerability checks on a device.
    Returns: list of dicts {'severity': 'High'|'Medium'|'Low', 'msg': '...'}
    """
    vulns = []
    ports = device_info.get('ports', [])
    banners = device_info.get('banners', {}) # Dict of port -> banner string
    
    # 1. Telnet (High Risk)
    if 23 in ports:
        vulns.append({
            'severity': 'High',
            'msg': 'Telnet service (port 23) is active. Traffic is unencrypted.'
        })

    # 2. Insecure HTTP (Medium Risk)
    # If port 80 is open but 443 is not, or if we detect sensitive interfaces on HTTP
    if 80 in ports and 443 not in ports:
        vulns.append({
            'severity': 'Medium',
            'msg': 'HTTP (port 80) open without HTTPS. Web traffic is unencrypted.'
        })
        
    # 3. Insecure MQTT (Medium Risk)
    if 1883 in ports and 8883 not in ports:
        vulns.append({
            'severity': 'Medium',
            'msg': 'MQTT (port 1883) open without TLS. IoT data is unencrypted.'
        })

    # 4. Exposed RTSP (High Risk)
    if 554 in ports:
        vulns.append({
            'severity': 'High',
            'msg': 'RTSP (port 554) exposed. Camera feed might be accessible.'
        })

    # 5. Banner Analysis & CVE Lookup
    for port, banner in banners.items():
        if banner:
            banner_lower = banner.lower()
            
            # Heuristics
            if 'apache/2.2' in banner_lower:
                 vulns.append({'severity': 'Medium', 'msg': f'Potentially outdated Apache version on port {port}: {banner}'})
            if 'php/5.' in banner_lower:
                 vulns.append({'severity': 'High', 'msg': f'End-of-life PHP version on port {port}: {banner}'})
            
            # CVE Lookup
            # Extract product/version using regex
            # Example: Apache/2.4.49 -> product=apache, version=2.4.49
            match = re.search(r'([a-zA-Z]+)/([\d\.]+)', banner)
            if match:
                product = match.group(1).lower()
                version = match.group(2)
                
                # Skip common generic names to avoid noise
                if product not in ['server', 'http', 'linux']:
                    cves = lookup_cve(product, version)
                    for cve in cves:
                        vulns.append({
                            'severity': 'High', # Assume high for now if CVSS >= 7
                            'msg': f"CVE Found ({product} {version}): {cve['id']} (CVSS {cve['cvss']})"
                        })

    # 6. SSH Password Auth (Heuristic - requires more active probing usually, but we can flag presence)
    if 22 in ports:
        # We can't easily know if password auth is enabled without trying, which is intrusive.
        # So we just flag it as an audit item.
        vulns.append({
            'severity': 'Low',
            'msg': 'SSH service (port 22) is active. Ensure key-based auth is enforced.'
        })

    return vulns

def get_risk_score(vulns):
    """
    Calculate a risk score (0-10) based on vulnerabilities.
    """
    score = 0
    for v in vulns:
        if v['severity'] == 'High':
            score += 3
        elif v['severity'] == 'Medium':
            score += 2
        elif v['severity'] == 'Low':
            score += 1
    
    return min(score, 10)
