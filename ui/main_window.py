from PySide6.QtWidgets import (
    QApplication,
    QWidget,
    QVBoxLayout,
    QListWidget,
    QPushButton,
    QMessageBox,
    QTabWidget,
)
from PySide6.QtCore import Slot, QThread, Signal

from core.discovery import (
    arp_scan,
    get_local_iface,
    scan_ports,
    PassiveMonitor,
    MDNSListener,
    PassiveMonitor,
    MDNSListener,
    get_os_info,
    resolve_hostname,
)
from core.fingerprint import get_vendor, get_hostname, get_http_banner
from core.classifier import classify_device
from core.vuln_checks import check_vulnerabilities, get_risk_score
from reports.exporter import export_to_json, export_to_pdf
from core.anomaly import anomaly_engine, simulate_telemetry
from db.storage import init_db, save_device, get_all_devices
from ui.dashboard import DashboardWidget

class DeviceScannerWorker(QThread):
    finished = Signal(dict)

    def __init__(self, ip, mac):
        super().__init__()
        self.ip = ip
        self.mac = mac

    def run(self):
        # 1. Hostname
        hostname = resolve_hostname(self.ip) or "Unknown"
        
        # 2. Ports
        open_ports = scan_ports(self.ip, ports=[22, 80, 443, 8080, 554, 1883])
        
        # 3. Vendor (already have it, but maybe refine?)
        vendor = get_vendor(self.mac)
        
        # 4. Classification
        device_info = {"vendor": vendor, "ports": open_ports, "hostname": hostname}
        cls_type, conf, _ = classify_device(device_info)
        
        # 5. OS Info
        os_info = get_os_info(self.ip)
        
        # 6. Vulns
        banners = {p: get_http_banner(self.ip, p) for p in open_ports if p in [80, 443, 8080]}
        device_info["banners"] = banners
        vulns = check_vulnerabilities(device_info)
        risk_score = get_risk_score(vulns)
        
        result = {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": hostname,
            "vendor": vendor,
            "ports": open_ports,
            "banners": banners,
            "classification": cls_type,
            "confidence": conf,
            "risk_score": risk_score,
            "vulns": vulns,
            "os_info": os_info,
        }
        self.finished.emit(result)

class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("IoTGuard - Demo")
        self.main_layout = QVBoxLayout()
        
        # Tabs
        self.tabs = QTabWidget()
        
        # Tab 1: Scanner
        self.scanner_widget = QWidget()
        self.scanner_layout = QVBoxLayout()
        self.list_widget = QListWidget()
        self.scan_btn = QPushButton("Scan Local Network (ARP)")
        self.scan_btn.clicked.connect(self.on_scan)
        self.export_btn = QPushButton("Export Report (PDF & JSON)")
        self.export_btn.clicked.connect(self.on_export)
        self.export_btn.setEnabled(False)
        self.scanner_layout.addWidget(self.scan_btn)
        self.scanner_layout.addWidget(self.export_btn)
        self.scanner_layout.addWidget(self.list_widget)
        self.scanner_widget.setLayout(self.scanner_layout)
        
        # Tab 2: Dashboard
        self.dashboard_widget = DashboardWidget()
        
        self.tabs.addTab(self.scanner_widget, "Scanner")
        self.tabs.addTab(self.dashboard_widget, "Dashboard")
        
        self.main_layout.addWidget(self.tabs)
        self.setLayout(self.main_layout)
        self.scanned_devices = []
        init_db()
        self.load_history()
        self.start_monitors()

    def start_monitors(self):
        """Start passive monitor and mDNS listener."""
        iface, _, _ = get_local_iface()
        if iface:
            self.passive_monitor = PassiveMonitor(self.on_passive_device_found, iface)
            self.passive_monitor.start()
        self.mdns_listener = MDNSListener(self.on_mdns_device_found)
        self.mdns_listener.start()

    @Slot(str, str, int)
    def on_passive_device_found(self, ip, mac, size):
        """Callback for passive monitor – log new devices."""
        # Update dashboard
        self.dashboard_widget.update_stats(ip, size)
        
        if any(d["mac"] == mac for d in self.scanned_devices):
            return
        
        print(f"Passive found: {ip} ({mac})")
        
        # Add to list
        vendor = get_vendor(mac)
        record = {
            "ip": ip,
            "mac": mac,
            "hostname": "Unknown",
            "vendor": vendor,
            "ports": [],
            "banners": {},
            "classification": "Unknown",
            "confidence": 0,
            "risk_score": 0,
            "vulns": [],
            "is_anomaly": False,
            "anomaly_score": 0,
            "os_info": None,
        }
        self.scanned_devices.append(record)
        self.add_device_to_list(record)
        save_device(record)
        
        # Start active scan
        worker = DeviceScannerWorker(ip, mac)
        worker.finished.connect(self.on_device_scan_finished)
        worker.start()
        # Keep reference to avoid GC
        self.active_scans = getattr(self, 'active_scans', [])
        self.active_scans.append(worker)
        worker.finished.connect(lambda: self.active_scans.remove(worker) if worker in self.active_scans else None)

    @Slot(dict)
    def on_device_scan_finished(self, result):
        """Update device record with scan results."""
        ip = result['ip']
        for i, d in enumerate(self.scanned_devices):
            if d['ip'] == ip:
                # Update record
                d.update(result)
                save_device(d)
                
                # Update UI
                # Find item in list
                # This is a bit inefficient, but fine for demo
                # We'll just reload the list or find the item
                # Let's just update the text of the item corresponding to this IP
                for j in range(self.list_widget.count()):
                    item = self.list_widget.item(j)
                    if item.text().startswith(f"{ip} ("):
                        # Re-format text
                        ports_str = f" | Ports: {d.get('ports', [])}" if d.get('ports') else ""
                        vendor_str = f" | Vendor: {d.get('vendor', 'Unknown')}"
                        host_str = f" | Host: {d.get('hostname', 'Unknown')}"
                        cls = d.get('classification', 'Unknown')
                        conf = d.get('confidence', 0)
                        cls_str = f" | Type: {cls} ({int(conf*100)}%)"
                        risk = d.get('risk_score', 0)
                        risk_str = f" | Risk: {risk}/10" if risk > 0 else ""
                        if risk >= 5:
                            risk_str = f" | ⚠️ RISK: {risk}/10"
                        anom = d.get('is_anomaly', False)
                        anom_str = " | 🚨 ANOMALY" if anom else ""
                        vulns = d.get('vulns', [])
                        vuln_summary = ""
                        if vulns:
                            vuln_summary = " [Vulns: " + ", ".join(v['msg'] for v in vulns) + "]"
                        os_info = d.get('os_info')
                        os_str = f" | OS: {os_info}" if os_info else ""
                        
                        item.setText(
                            f"{d['ip']} ({d['mac']}){cls_str}{risk_str}{anom_str}{os_str}{host_str}{vendor_str}{ports_str}{vuln_summary}"
                        )
                        # Update icon
                        icon_name = "unknown"
                        if "IoT" in cls: icon_name = "iot"
                        elif "Mobile" in cls: icon_name = "mobile"
                        elif "Desktop" in cls: icon_name = "desktop"
                        elif "Router" in cls: icon_name = "router"
                        
                        # We haven't implemented icon loading yet, but if we did:
                        # item.setIcon(QIcon(f"resources/icons/{icon_name}.png"))
                        break
                print(f"Updated info for {ip}")
                break

    @Slot(str, str)
    def on_mdns_device_found(self, ip, name):
        """Update hostname from mDNS discovery."""
        updated = False
        for d in self.scanned_devices:
            if d["ip"] == ip and d.get("hostname") != name:
                d["hostname"] = name
                updated = True
                print(f"Updated hostname for {ip} to {name}")
        if updated:
            self.load_history()

    def load_history(self):
        """Load devices from DB and display them."""
        devices = get_all_devices()
        if devices:
            self.scanned_devices = devices
            self.list_widget.clear()
            self.list_widget.addItem(f"--- Loaded {len(devices)} devices from history ---")
            for d in devices:
                self.add_device_to_list(d)
            self.export_btn.setEnabled(True)

    def add_device_to_list(self, d):
        """Format a device entry for the list widget."""
        ports_str = f" | Ports: {d.get('ports', [])}" if d.get('ports') else ""
        vendor_str = f" | Vendor: {d.get('vendor', 'Unknown')}"
        host_str = f" | Host: {d.get('hostname', 'Unknown')}"
        cls = d.get('classification', 'Unknown')
        conf = d.get('confidence', 0)
        cls_str = f" | Type: {cls} ({int(conf*100)}%)"
        risk = d.get('risk_score', 0)
        risk_str = f" | Risk: {risk}/10" if risk > 0 else ""
        if risk >= 5:
            risk_str = f" | ⚠️ RISK: {risk}/10"
        anom = d.get('is_anomaly', False)
        anom_str = " | 🚨 ANOMALY" if anom else ""
        vulns = d.get('vulns', [])
        vuln_summary = ""
        if vulns:
            vuln_summary = " [Vulns: " + ", ".join(v['msg'] for v in vulns) + "]"
        os_info = d.get('os_info')
        os_str = f" | OS: {os_info}" if os_info else ""
        self.list_widget.addItem(
            f"{d['ip']} ({d['mac']}){cls_str}{risk_str}{anom_str}{os_str}{host_str}{vendor_str}{ports_str}{vuln_summary}"
        )

    def on_export(self):
        if not self.scanned_devices:
            return
        success, msg = export_to_json(self.scanned_devices)
        if success:
            self.list_widget.addItem(f"Export: {msg}")
        else:
            QMessageBox.warning(self, "Export Error", msg)
        success, msg = export_to_pdf(self.scanned_devices)
        if success:
            self.list_widget.addItem(f"Export: {msg}")
        else:
            QMessageBox.warning(self, "Export Error", msg)

    def on_scan(self):
        iface_name, ip, _ = get_local_iface()
        if not iface_name:
            QMessageBox.critical(self, "Error", "Could not find active network interface.")
            return
        cidr = f"{ip}/24"
        self.list_widget.clear()
        self.list_widget.addItem(f"Scanning {cidr} on interface: {iface_name}...")
        self.scan_btn.setEnabled(False)
        self.export_btn.setEnabled(False)
        self.scanned_devices = []
        devices = arp_scan(cidr, iface=iface_name)
        for d in devices:
            open_ports = scan_ports(d['ip'], ports=[22, 80, 443, 8080])
            vendor = get_vendor(d['mac'])
            hostname = get_hostname(d['ip']) or "Unknown"
            # Classification
            device_info = {"vendor": vendor, "ports": open_ports, "hostname": hostname}
            cls_type, conf, _ = classify_device(device_info)
            # OS Fingerprinting
            os_info = get_os_info(d['ip'])
            # Vulnerability checks
            banners = {p: get_http_banner(d['ip'], p) for p in open_ports if p in [80, 443, 8080]}
            device_info["banners"] = banners
            vulns = check_vulnerabilities(device_info)
            risk_score = get_risk_score(vulns)
            # Anomaly simulation
            for _ in range(15):
                anomaly_engine.update_telemetry(d['mac'], simulate_telemetry("IoT" if cls_type == "IoT" else "Non-IoT"))
            import random
            if random.random() > 0.8:
                curr_metrics = [50000, 50000, 50]
            else:
                curr_metrics = simulate_telemetry("IoT" if cls_type == "IoT" else "Non-IoT")
            is_anomaly, anom_score = anomaly_engine.check_anomaly(d['mac'], curr_metrics)
            # Add to UI
            self.list_widget.addItem(
                f"{d['ip']} ({d['mac']}) | Type: {cls_type} ({int(conf*100)}%)"
                f" | Risk: {risk_score}/10" if risk_score > 0 else ""
                f" | ⚠️ RISK: {risk_score}/10" if risk_score >= 5 else ""
                f" | OS: {os_info}" if os_info else ""
                f" | Host: {hostname} | Vendor: {vendor}"
                f" | Ports: {open_ports}" if open_ports else ""
                f" [Vulns: {', '.join(v['msg'] for v in vulns)}]" if vulns else ""
                f" | 🚨 ANOMALY" if is_anomaly else ""
            )
            record = {
                "ip": d['ip'],
                "mac": d['mac'],
                "hostname": hostname,
                "vendor": vendor,
                "ports": open_ports,
                "banners": banners,
                "classification": cls_type,
                "confidence": conf,
                "risk_score": risk_score,
                "vulns": vulns,
                "is_anomaly": is_anomaly,
                "anomaly_score": anom_score,
                "os_info": os_info,
            }
            self.scanned_devices.append(record)
            save_device(record)
        if not devices:
            self.list_widget.addItem("No devices found (or permission denied).")
        self.scan_btn.setEnabled(True)
        self.export_btn.setEnabled(True)
