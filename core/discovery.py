from scapy.all import ARP, Ether, srp, conf, sniff, IP, TCP, sr1, ICMP
import socket
import netifaces
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from scapy.arch.windows import get_windows_if_list
from zeroconf import ServiceBrowser, Zeroconf
import nmap

def get_local_iface():
    """
    Detects the active network interface and its IP/netmask.
    """
    # Auto-detect interface based on default gateway
    gws = netifaces.gateways()
    default_gw = gws.get('default', {}).get(netifaces.AF_INET)
    
    if default_gw:
        gw_ip, iface_guid = default_gw
        # Find the matching Scapy interface name
        try:
            for i in get_windows_if_list():
                if i['guid'] == iface_guid or i['name'] == iface_guid:
                    # Return Scapy name, IP, Netmask (we'll get IP/mask from netifaces using the GUID)
                    addrs = netifaces.ifaddresses(iface_guid)
                    if netifaces.AF_INET in addrs:
                        ip_info = addrs[netifaces.AF_INET][0]
                        return i['name'], ip_info.get('addr'), ip_info.get('netmask')
        except Exception as e:
            print(f"Error matching interface: {e}")

    # Fallback: Loop through all interfaces
    for iface in netifaces.interfaces():
        addrs = netifaces.ifaddresses(iface)
        if netifaces.AF_INET in addrs:
            for a in addrs[netifaces.AF_INET]:
                ip = a.get('addr')
                if ip and not ip.startswith("127."):
                    return iface, ip, a.get('netmask')
    return None, None, None

def resolve_hostname(ip):
    """
    Resolve IP to hostname using reverse DNS.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except:
        return None

def arp_scan(ip_cidr, iface=None):
    """
    Perform a safe ARP scan on the local subnet.
    """
    print(f"Scanning {ip_cidr} on interface {iface}...")
    try:
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=ip_cidr), timeout=2, verbose=False, iface=iface)
        devices = []
        for s, r in ans:
            devices.append({'ip': r.psrc, 'mac': r.hwsrc})
        return devices
    except Exception as e:
        print(f"ARP scan failed: {e}")
        return []

def check_port(ip, port, timeout=1):
    """
    Check if a single TCP port is open.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                return port
    except:
        pass
    return None

def scan_ports(ip, ports=[21, 22, 23, 80, 443, 8080]):
    """
    Scan a list of ports on a target IP using threads.
    """
    open_ports = []
    with ThreadPoolExecutor(max_workers=10) as executor:
        results = executor.map(lambda p: check_port(ip, p), ports)
        for p in results:
            if p:
                open_ports.append(p)
    return open_ports

def get_os_info_nmap(ip):
    """
    Attempt to detect OS using Nmap.
    Requires Nmap to be installed on the system.
    """
    try:
        nm = nmap.PortScanner()
        # -O: OS detection, --osscan-guess: Guess if unsure, -T4: Faster timing
        # We scan a few common ports to help OS detection
        nm.scan(ip, arguments='-O --osscan-guess -T4 -p 22,80,443,445,139,8080')
        
        if ip in nm.all_hosts():
            if 'osmatch' in nm[ip]:
                matches = nm[ip]['osmatch']
                if matches:
                    # Return the best match name and accuracy
                    best = matches[0]
                    return f"{best['name']} ({best['accuracy']}%)"
    except Exception:
        return None
    return None

def get_os_info_scapy(ip):
    """
    Fallback OS detection using IP TTL from Scapy.
    Sends a simple TCP SYN to port 80 or ICMP echo.
    """
    try:
        # Try TCP SYN to port 80 first
        pkt = IP(dst=ip)/TCP(dport=80, flags="S")
        ans = sr1(pkt, timeout=1, verbose=0)
        
        ttl = None
        if ans:
            ttl = ans.ttl
        else:
            # Try ICMP if TCP fails
            pkt = IP(dst=ip)/ICMP()
            ans = sr1(pkt, timeout=1, verbose=0)
            if ans:
                ttl = ans.ttl
        
        if ttl:
            # Simple TTL heuristics
            if ttl <= 64:
                return f"Linux/Unix (TTL={ttl})"
            elif ttl <= 128:
                return f"Windows (TTL={ttl})"
            elif ttl <= 255:
                return f"Network Device (TTL={ttl})"
            else:
                return f"Unknown (TTL={ttl})"
    except Exception as e:
        print(f"Scapy OS scan failed: {e}")
    return None

def get_os_info(ip):
    """
    Get OS info using Nmap if available, otherwise fallback to Scapy.
    """
    # Try Nmap first
    os_info = get_os_info_nmap(ip)
    if os_info:
        return os_info
    
    # Fallback to Scapy
    return get_os_info_scapy(ip)

class PassiveMonitor(threading.Thread):
    def __init__(self, callback, iface=None):
        super().__init__()
        self.callback = callback
        self.iface = iface
        self.stop_event = threading.Event()
        self.daemon = True

    def run(self):
        print(f"Starting passive monitor on {self.iface}...")
        # Sniff for IP packets
        try:
            sniff(iface=self.iface, prn=self.process_packet, store=0, 
                  stop_filter=lambda x: self.stop_event.is_set())
        except Exception as e:
            print(f"Passive monitor failed: {e}")

    def process_packet(self, packet):
        if IP in packet and Ether in packet:
            src_ip = packet[IP].src
            src_mac = packet[Ether].src
            # Ignore broadcast/multicast if needed, but for now capture all unique sources
            self.callback(src_ip, src_mac, len(packet))

    def stop(self):
        self.stop_event.set()

class MDNSListener:
    def __init__(self, callback):
        self.zeroconf = Zeroconf()
        self.callback = callback
        self.browser = None

    def start(self):
        # Browse for common services
        services = ["_http._tcp.local.", "_googlecast._tcp.local.", "_ipp._tcp.local.", "_hap._tcp.local.", "_spotify-connect._tcp.local."]
        self.browser = ServiceBrowser(self.zeroconf, services, handlers=[self.on_service_state_change])

    def on_service_state_change(self, zeroconf, service_type, name, state_change):
        if state_change.name == "Added":
            try:
                info = zeroconf.get_service_info(service_type, name)
                if info:
                    # Parse IP
                    addresses = [socket.inet_ntoa(addr) for addr in info.addresses]
                    if addresses:
                        friendly_name = name.split('.')[0]
                        # Callback with IP and Name
                        self.callback(addresses[0], friendly_name)
            except Exception as e:
                print(f"Error parsing mDNS info: {e}")

    def stop(self):
        self.zeroconf.close()
