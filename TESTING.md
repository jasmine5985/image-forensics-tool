# 🧪 Forensic Validation and Testing

## 📌 Objective
This testing ensures that the Digital Image Forensics Tool correctly analyzes images, extracts metadata, detects anomalies, and generates forensic reports.

---

## ✅ Test Case 1: Image with EXIF Metadata

**Input:** JPG image captured from a camera or mobile phone.

**Expected Result:**
- EXIF metadata is extracted
- Camera details appear
- SHA-256 hash is generated

**Status:** Pass

---

## 🌍 Test Case 2: Image with GPS Data

**Input:** Image containing GPS coordinates.

**Expected Result:**
- Latitude and longitude extracted
- Location shown on map

**Status:** Pass

---

## ❌ Test Case 3: Image without EXIF

**Input:** PNG image or downloaded image.

**Expected Result:**
- Tool detects missing metadata
- Shows anomaly warning

**Status:** Pass

---

## ⚠️ Test Case 4: Edited Image

**Input:** Image edited using Photoshop or Canva.

**Expected Result:**
- Editing software detected
- Anomaly reported

**Status:** Pass

---

## 🚨 Test Case 5: Extension Mismatch

**Input:** Rename image.png to image.jpg

**Expected Result:**
- Tool detects mismatch
- Shows critical anomaly

**Status:** Pass

---

## 🕒 Test Case 6: Multiple Images Timeline

**Input:** Multiple images with different timestamps

**Expected Result:**
- Images sorted chronologically
- Timeline displayed

**Status:** Pass

---

## 🗺️ Test Case 7: Combined Map

**Input:** Multiple images with GPS

**Expected Result:**
- All locations shown on one map

**Status:** Pass

---

## 📄 Test Case 8: Report Generation

**Input:** Any analyzed image

**Expected Result:**
- PDF report generated
- Saved in reports folder

**Status:** Pass

---

## 🔐 Test Case 9: Chain of Custody

**Input:** Analyze image + generate report

**Expected Result:**
- Log saved in CSV file
- Includes timestamp and actions

**Status:** Pass

---

## 🎯 Final Result
The tool successfully performs digital forensic analysis including metadata extraction, anomaly detection, timeline generation, map visualization, report generation, and chain of custody logging.