from flask import Flask, render_template, request, send_file, redirect, url_for
import os
import datetime

from utils.forensics_core import extract_exif_tags, calculate_sha256
from utils.gps_utils import extract_gps_coords
from utils.map_utils import generate_map
from utils.analysis import analyze_metadata
from utils.report_utils import generate_pdf_report
from utils.custody_logger import log_evidence

app = Flask(__name__)
# In-memory storage for the current session's results to support combined reports/maps
session_results = []

UPLOAD_FOLDER = "uploads"
REPORTS_FOLDER = "reports"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORTS_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

@app.route('/')
def home():
    return render_template("index.html")

@app.route('/upload', methods=['POST'])
def upload():
    files = request.files.getlist("image")
    results = []

    for file in files:
        if file and file.filename:
            path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
            file.save(path)

            # EXIF
            exif_data = extract_exif_tags(path)

            # SHA256 and log
            sha256 = calculate_sha256(path)
            
            # Log to real Chain of Custody
            log_evidence(
                filename=file.filename,
                file_path=path,
                sha256_hash=sha256,
                action="Image Upload and Initial Analysis",
                investigator_name="System" # Or get from session/user input if available
            )

            # GPS
            lat, lon = extract_gps_coords(exif_data)
            map_path = None
            if lat is not None and lon is not None:
                map_filename = f"map_{file.filename}.html"
                map_path_abs = generate_map(lat, lon, output_dir="static/maps", filename=map_filename)
                if map_path_abs:
                    map_path = url_for('static', filename=f'maps/{map_filename}')

            # Analysis
            alerts = analyze_metadata(exif_data, image_path=path)

            # Dates for timeline
            date_time = "Unknown Date"
            if exif_data:
                date_time = exif_data.get('Image DateTime') or exif_data.get('EXIF DateTimeOriginal') or "Unknown Date"

            results.append({
                "name": file.filename,
                "path": path,
                "sha256": sha256,
                "exif": exif_data,
                "alerts": alerts,
                "map_path": map_path,
                "date_time": str(date_time)
            })

    # Sort results by date for the timeline
    results.sort(key=lambda x: x["date_time"] if x["date_time"] != "Unknown Date" else "9999")
    
    global session_results
    session_results = results

    return render_template("result.html", results=results)

@app.route('/generate_report_pdf', methods=['POST'])
def generate_report_pdf():
    filename = request.form.get("filename")
    path = request.form.get("path")
    sha256 = request.form.get("sha256")
    
    if not filename or not path:
        return redirect(url_for('home'))
        
    report_path = os.path.join(REPORTS_FOLDER, f"report_{filename}.pdf")
    
    # Re-extract data to pass to report generator
    exif_data = extract_exif_tags(path)
    alerts = analyze_metadata(exif_data, image_path=path)
    lat, lon = extract_gps_coords(exif_data)
    
    # Log report generation action
    log_evidence(
        filename=filename,
        file_path=path,
        sha256_hash=sha256,
        action="Generated PDF Report",
        investigator_name="System"
    )
    
    report_path = generate_pdf_report(
        filename=filename,
        file_path=path,
        sha256_hash=sha256,
        exif_data=exif_data,
        lat=lat,
        lon=lon,
        alerts=alerts,
        all_evidence=session_results
    )
    
    return send_file(report_path, as_attachment=True)

@app.route('/generate_combined_map', methods=['POST'])
def generate_combined_map_route():
    global session_results
    if not session_results:
        return redirect(url_for('home'))
        
    map_path = generate_multi_image_map(session_results)
    if map_path:
        return send_file(map_path, as_attachment=True)
    return redirect(url_for('home'))

@app.route('/download_custody_log')
def download_custody_log():
    log_path = os.path.join(REPORTS_FOLDER, "chain_of_custody_log.csv")
    if os.path.exists(log_path):
        return send_file(log_path, as_attachment=True)
    return redirect(url_for('home'))

if __name__ == "__main__":
    app.run(debug=True)