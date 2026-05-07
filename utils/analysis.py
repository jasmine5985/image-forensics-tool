import os
import datetime
from PIL import Image

def analyze_metadata(exif_data, image_path=None):
    """
    Performs forensic anomaly detection on EXIF metadata and file integrity.
    Returns a list of alert dictionaries.
    """
    alerts = []
    
    # 1. Extension Mismatch Check
    if image_path and os.path.exists(image_path):
        try:
            with Image.open(image_path) as img:
                actual_format = img.format.lower() # e.g., 'jpeg', 'png'
                ext = os.path.splitext(image_path)[1].lower().strip('.')
                
                # Normalize common extensions
                if ext == 'jpg': ext = 'jpeg'
                if ext == 'tif': ext = 'tiff'
                
                if actual_format != ext:
                    alerts.append({
                        "type": "CRITICAL", 
                        "message": f"File extension mismatch! Extension is '.{ext}' but internal format is '{actual_format}'."
                    })
        except Exception as e:
            alerts.append({"type": "WARNING", "message": f"Could not verify file format: {str(e)}"})

    # 2. No EXIF Data Found
    if not exif_data:
        msg = "No EXIF metadata found."
        if image_path and image_path.lower().endswith('.png'):
            msg += " PNG images often lack EXIF, which can hide capture context."
        else:
            msg += " The file may have been stripped or is not an original photograph."
        alerts.append({"type": "WARNING", "message": msg})
        return alerts

    # 3. Missing Camera Info
    if 'Image Make' not in exif_data and 'Make' not in exif_data:
        alerts.append({"type": "WARNING", "message": "Missing camera 'Make' tag. Original photographs typically identify the manufacturer."})
    
    if 'Image Model' not in exif_data and 'Model' not in exif_data:
        alerts.append({"type": "WARNING", "message": "Missing camera 'Model' tag. This is unusual for unedited digital evidence."})

    # 4. Editing Software Detection
    software_tag = str(exif_data.get('Image Software', exif_data.get('Software', ''))).lower()
    editing_keywords = ['photoshop', 'gimp', 'lightroom', 'canva', 'paint', 'adobe', 'corel', 'picasa']
    if software_tag:
        if any(keyword in software_tag for keyword in editing_keywords):
            alerts.append({
                "type": "CRITICAL", 
                "message": f"Editing software detected in metadata: '{software_tag}'. The image integrity is compromised."
            })

    # 5. Timestamp Checks
    dt_image = exif_data.get('Image DateTime')
    dt_orig = exif_data.get('EXIF DateTimeOriginal')
    
    # Missing timestamp
    if not dt_orig and not dt_image:
        alerts.append({"type": "WARNING", "message": "Missing DateTimeOriginal and Image DateTime. Temporal context cannot be established."})
    
    # Inconsistency
    if dt_orig and dt_image and str(dt_orig) != str(dt_image):
        alerts.append({"type": "CRITICAL", "message": f"Temporal inconsistency detected! Original: {dt_orig} vs Modified: {dt_image}."})

    # GPS exists but no timestamp
    if ('GPS GPSLatitude' in exif_data or 'GPS GPSLongitude' in exif_data) and not dt_orig:
        alerts.append({"type": "CRITICAL", "message": "Inconsistent evidence: GPS coordinates exist but the original capture timestamp is missing."})

    # Detailed Timestamp Analysis (Future/Old)
    ts_to_check = dt_orig or dt_image
    if ts_to_check:
        try:
            # EXIF Date format is usually 'YYYY:MM:DD HH:MM:SS'
            ts_str = str(ts_to_check).replace('-', ':')
            ts_dt = datetime.datetime.strptime(ts_str[:19], '%Y:%m:%d %H:%M:%S')
            
            now = datetime.datetime.now()
            if ts_dt > now + datetime.timedelta(days=1):
                alerts.append({"type": "CRITICAL", "message": f"Suspicious future timestamp detected: {ts_dt}. This indicates a manually adjusted clock."})
            
            if ts_dt.year < 2000:
                alerts.append({"type": "WARNING", "message": f"Suspiciously old timestamp detected: {ts_dt}. Most digital forensics cases involve post-2000 hardware."})
        except:
            pass # Invalid date format

    # Final Summary
    if not any(a["type"] in ["CRITICAL", "WARNING"] for a in alerts):
        alerts.append({"type": "SUCCESS", "message": "No major metadata anomalies detected."})

    return alerts
