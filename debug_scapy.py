from scapy.all import get_if_list, conf, get_working_if
import netifaces
import sys

print(f"Python: {sys.executable}")

print("\n--- Scapy Interfaces ---")
try:
    print(get_if_list())
except Exception as e:
    print(f"Error listing scapy ifs: {e}")

print("\n--- Scapy Default Interface ---")
print(conf.iface)

print("\n--- Netifaces Gateways ---")
try:
    gws = netifaces.gateways()
    print(gws)
    default_gw = gws.get('default', {}).get(netifaces.AF_INET)
    if default_gw:
        print(f"Default Gateway: {default_gw}")
    else:
        print("No default gateway found.")
except Exception as e:
    print(f"Error with netifaces: {e}")
