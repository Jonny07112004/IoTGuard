import os

file_path = 'venv/main.py'
print(f"Patching {file_path}...")

with open(file_path, 'r') as f:
    lines = f.readlines()

new_lines = []
import_added = False
arp_scan_modified = False

for line in lines:
    # Add imports at the top
    if (line.startswith('import ') or line.startswith('from ')) and not import_added:
        new_lines.append("import netifaces\n")
        new_lines.append("from scapy.arch.windows import get_windows_if_list\n")
        new_lines.append(line)
        import_added = True
        continue

    # Modify arp_scan function
    if 'def arp_scan(' in line:
        new_lines.append(line)
        if not arp_scan_modified:
            new_lines.append("    # Auto-detect interface\n")
            new_lines.append("    gws = netifaces.gateways()\n")
            new_lines.append("    default_gw = gws.get('default', {}).get(netifaces.AF_INET)\n")
            new_lines.append("    iface_to_use = None\n")
            new_lines.append("    if default_gw:\n")
            new_lines.append("        gw_ip, iface_guid = default_gw\n")
            new_lines.append("        # Match with Scapy interface\n")
            new_lines.append("        try:\n")
            new_lines.append("            for i in get_windows_if_list():\n")
            new_lines.append("                if i['guid'] == iface_guid or i['name'] == iface_guid:\n")
            new_lines.append("                    iface_to_use = i['name']\n")
            new_lines.append("                    break\n")
            new_lines.append("        except:\n")
            new_lines.append("            pass\n")
            new_lines.append("    print(f'Using interface: {iface_to_use}')\n")
            arp_scan_modified = True
        continue
        
    # Modify scapy.arping call
    if 'scapy.arping(' in line:
        if 'iface=' not in line:
            # Replace the closing parenthesis with the new argument
            # We assume the call ends on this line or we just append to the args
            # If it ends with ')'
            if line.strip().endswith(')'):
                 line = line.replace(')', ', iface=iface_to_use)')
            else:
                 # If it's multi-line, this might be tricky, but let's try to just append it before the last parenthesis if present
                 # Or just replace 'verbose=False)' which we saw in traceback
                 if 'verbose=False' in line:
                     line = line.replace('verbose=False', 'verbose=False, iface=iface_to_use')
        new_lines.append(line)
    else:
        new_lines.append(line)

with open(file_path, 'w') as f:
    f.writelines(new_lines)

print("Fixed main.py successfully.")
