import json
import os
from datetime import datetime
from collections import Counter
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib import colors
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.legends import Legend
from reportlab.graphics import renderPDF

def export_to_json(devices, filename="scan_report.json"):
    """
    Export device list to a JSON file.
    """
    try:
        with open(filename, 'w') as f:
            json.dump(devices, f, indent=4)
        return True, f"Successfully exported to {filename}"
    except Exception as e:
        return False, f"JSON Export failed: {e}"

def draw_pie_chart(c, data, x, y, title):
    """
    Draw a pie chart with legend at (x, y).
    data: dict of {label: value}
    """
    if not data:
        return

    d = Drawing(300, 200)
    
    pie = Pie()
    pie.x = 0
    pie.y = 50
    pie.width = 100
    pie.height = 100
    pie.data = list(data.values())
    pie.labels = list(data.keys())
    
    # Simple color scheme
    pie.slices.strokeWidth = 0.5
    pie.slices[0].fillColor = colors.lightblue
    pie.slices[1].fillColor = colors.lightgreen
    pie.slices[2].fillColor = colors.lightcoral
    pie.slices[3].fillColor = colors.lightyellow
    pie.slices[4].fillColor = colors.lavender
    
    legend = Legend()
    legend.x = 120
    legend.y = 100
    legend.alignment = 'right'
    # Better legend mapping
    legend.colorNamePairs = []
    for i, label in enumerate(pie.labels):
        color = pie.slices[i].fillColor
        legend.colorNamePairs.append((color, f"{label} ({pie.data[i]})"))

    d.add(pie)
    d.add(legend)
    
    renderPDF.draw(d, c, x, y)
    
    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y + 160, title)

def export_to_pdf(devices, filename="scan_report.pdf"):
    """
    Export device list to a detailed PDF report with charts.
    """
    try:
        c = canvas.Canvas(filename, pagesize=letter)
        width, height = letter
        
        # --- PAGE 1: Executive Summary ---
        
        # Title
        c.setFont("Helvetica-Bold", 20)
        c.drawString(50, height - 50, "IoTGuard Security Report")
        
        c.setFont("Helvetica", 10)
        c.drawString(50, height - 70, f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Statistics
        total_devices = len(devices)
        high_risk = sum(1 for d in devices if d.get('risk_score', 0) >= 7)
        avg_risk = sum(d.get('risk_score', 0) for d in devices) / total_devices if total_devices > 0 else 0
        
        # Scorecard Box
        c.setStrokeColorRGB(0.8, 0.8, 0.8)
        c.rect(50, height - 180, 500, 80, fill=0)
        
        c.setFont("Helvetica-Bold", 14)
        c.drawString(70, height - 110, "Scorecard")
        
        c.setFont("Helvetica", 12)
        c.drawString(70, height - 140, f"Total Devices: {total_devices}")
        c.drawString(220, height - 140, f"High Risk: {high_risk}")
        c.drawString(370, height - 140, f"Avg Risk Score: {avg_risk:.1f}/10")
        
        if high_risk > 0:
            c.setFillColorRGB(1, 0, 0)
            c.drawString(220, height - 160, "ACTION REQUIRED")
            c.setFillColorRGB(0, 0, 0)
        else:
            c.setFillColorRGB(0, 0.5, 0)
            c.drawString(220, height - 160, "Network Healthy")
            c.setFillColorRGB(0, 0, 0)

        # Charts
        # Type Distribution
        type_counts = Counter(d.get('classification', 'Unknown') for d in devices)
        draw_pie_chart(c, type_counts, 50, height - 400, "Device Types")
        
        # Risk Distribution
        risk_counts = Counter()
        for d in devices:
            score = d.get('risk_score', 0)
            if score < 4: risk_counts['Low'] += 1
            elif score < 7: risk_counts['Medium'] += 1
            else: risk_counts['High'] += 1
        
        draw_pie_chart(c, risk_counts, 300, height - 400, "Risk Distribution")
        
        c.showPage()
        
        # --- PAGE 2+: Detailed List ---
        y = height - 50
        c.setFont("Helvetica-Bold", 16)
        c.drawString(50, y, "Detailed Device List")
        y -= 30
        
        for d in devices:
            if y < 100: # New page
                c.showPage()
                y = height - 50
            
            # Device Header
            c.setFont("Helvetica-Bold", 12)
            c.drawString(50, y, f"IP: {d.get('ip')} | MAC: {d.get('mac')}")
            y -= 15
            
            # Details
            c.setFont("Helvetica", 10)
            c.drawString(70, y, f"Hostname: {d.get('hostname', 'Unknown')}")
            c.drawString(300, y, f"Vendor: {d.get('vendor', 'Unknown')}")
            y -= 15
            
            c.drawString(70, y, f"Type: {d.get('classification', 'Unknown')} (Conf: {int(d.get('confidence', 0)*100)}%)")
            y -= 15
            
            ports = d.get('ports', [])
            if ports:
                c.drawString(70, y, f"Open Ports: {ports}")
                y -= 15
                
            # Vulnerabilities
            vulns = d.get('vulns', [])
            if vulns:
                c.setFillColorRGB(1, 0, 0) # Red
                c.drawString(70, y, "Vulnerabilities:")
                y -= 15
                for v in vulns:
                    c.drawString(90, y, f"- [{v['severity']}] {v['msg']}")
                    y -= 15
                c.setFillColorRGB(0, 0, 0) # Black
            
            y -= 15 # Spacing
            c.setStrokeColorRGB(0.9, 0.9, 0.9)
            c.line(50, y, 550, y)
            y -= 15
            
        c.save()
        return True, f"Successfully exported to {filename}"
    except Exception as e:
        import traceback
        traceback.print_exc()
        return False, f"PDF Export failed: {e}"
