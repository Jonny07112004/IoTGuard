import nmap
import sys

try:
    nm = nmap.PortScanner()
    print("Nmap found:", nm.nmap_version())
except Exception as e:
    print("Nmap error:", e)
