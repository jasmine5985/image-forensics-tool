from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib.utils import simpleSplit
import os
import csv
import uuid

def generate_pdf_report(filename, file_path, sha256_hash, exif_data, lat, lon, alerts, all_evidence=None):
    """
    Generates a PDF report for the digital image forensic analysis.
    If all_evidence is provided, includes a case timeline summary.
    """
    unique_id = uuid.uuid4().hex[:8]
    base_name, _ = os.path.splitext(filename)
    report_path = os.path.join("reports", f"report_{base_name}_{unique_id}.pdf")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    
    c = canvas.Canvas(report_path, pagesize=letter)
    width, height = letter
    
    # Title
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, height - 50, "Forensic Analysis Report")
    
    y = height - 80

    # 1. Case Timeline Summary (If multiple images)
    if all_evidence and len(all_evidence) > 1:
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y, "Case Forensic Timeline Summary")
        c.setFont("Helvetica", 10)
        y -= 15
        
        # Sort evidence by timestamp
        sorted_evidence = sorted(all_evidence, key=lambda x: x.get("date_time", "Unknown timestamp") if x.get("date_time") != "Unknown timestamp" else "9999")
        
        for item in sorted_evidence:
            ts = item.get("date_time", "Unknown timestamp")
            fname = item.get("filename", "Unknown")
            status = "CLEAN"
            if item.get("alerts"):
                if any(a["type"] == "CRITICAL" for a in item["alerts"]):
                    status = "CRITICAL"
                elif any(a["type"] == "WARNING" for a in item["alerts"]):
                    status = "WARNING"
            
            text = f"- {ts} | {fname} | Status: {status}"
            c.drawString(60, y, text)
            y -= 15
            if y < 50:
                c.showPage()
                y = height - 50
                c.setFont("Helvetica", 10)
        y -= 20

    # 2. File Info
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Subject File Information")
    c.setFont("Helvetica", 10)
    y -= 15
    c.drawString(50, y, f"Filename: {filename}")
    y -= 15
    c.drawString(50, y, f"File Path: {file_path}")
    y -= 15
    c.drawString(50, y, f"SHA-256 Hash: {sha256_hash}")
    y -= 15
    
    # Timestamp
    ts_val = "Unknown timestamp"
    if exif_data:
        ts_val = exif_data.get('EXIF DateTimeOriginal') or exif_data.get('Image DateTime') or "Unknown timestamp"
    c.drawString(50, y, f"Metadata Timestamp: {ts_val}")
    y -= 30
    
    # 3. GPS Info
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Geolocation Evidence")
    c.setFont("Helvetica", 10)
    y -= 15
    if lat is not None and lon is not None:
        c.drawString(50, y, f"Latitude: {lat}")
        c.drawString(250, y, f"Longitude: {lon}")
    else:
        c.drawString(50, y, "No GPS coordinates found in metadata.")
    y -= 30
    
    # 4. Analysis Alerts (Anomaly Status)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Forensic Anomaly Detection Results")
    c.setFont("Helvetica", 10)
    y -= 15
    if alerts:
        for alert in alerts:
            c.drawString(50, y, f"[{alert.get('type')}] {alert.get('message')}")
            y -= 15
            if y < 50:
                c.showPage()
                y = height - 50
                c.setFont("Helvetica", 10)
    else:
        c.drawString(50, y, "No anomalies detected.")
        y -= 15
    y -= 30
    
    # 5. Chain of Custody Log
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Chain of Custody History")
    c.setFont("Helvetica", 10)
    y -= 15
    
    log_file = os.path.join("reports", "chain_of_custody_log.csv")
    if os.path.exists(log_file):
        with open(log_file, mode='r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                if row.get("SHA-256 Hash") == sha256_hash:
                    ts = row.get("Timestamp", "")
                    action = row.get("Action", "")
                    inv = row.get("Investigator", "")
                    text = f"[{ts}] {action} by {inv}"
                    lines = simpleSplit(text, "Helvetica", 10, width - 100)
                    for line in lines:
                        c.drawString(50, y, line)
                        y -= 15
                        if y < 50:
                            c.showPage()
                            y = height - 50
                            c.setFont("Helvetica", 10)
    else:
        c.drawString(50, y, "No chain of custody log file found.")
        y -= 15
    y -= 30
    
    # 6. Full EXIF Metadata
    c.setFont("Helvetica-Bold", 12)
    c.drawString(50, y, "Complete EXIF Metadata")
    c.setFont("Helvetica", 10)
    y -= 15
    if exif_data:
        for key, value in exif_data.items():
            text = f"{key}: {value}"
            lines = simpleSplit(text, "Helvetica", 10, width - 100)
            for line in lines:
                c.drawString(50, y, line)
                y -= 15
                if y < 50:
                    c.showPage()
                    y = height - 50
                    c.setFont("Helvetica", 10)
    else:
        c.drawString(50, y, "No EXIF data extracted.")
        
    c.save()
    return report_path
