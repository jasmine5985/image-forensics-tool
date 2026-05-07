# 🛡️ Advanced Digital Image Forensics Tool

## 👨‍🏫 Instructor
Dr. Mariam Adel

---

## 📌 Project Description
This project is a **Digital Image Forensics Tool** designed to analyze digital images and extract hidden metadata (EXIF data).

The tool helps investigators:
- Identify where and when an image was taken
- Detect possible image manipulation
- Analyze multiple images as forensic evidence
- Generate professional forensic reports

---

## 🎯 Features

### 🔍 EXIF Metadata Extraction
- Extracts camera details (Make, Model)
- Extracts capture timestamp and technical parameters

### 🌍 GPS & Geolocation Analysis
- Decodes GPS coordinates from EXIF
- Displays image location on an interactive map

### 🗺️ Combined Investigation Map
- Displays multiple image locations together
- Helps identify geographic patterns in evidence

### 🕒 Forensic Timeline
- Sorts images chronologically
- Displays capture sequence of all evidence

### ⚠️ Forensic Anomaly Detection
Detects suspicious patterns such as:
- Edited images (software detection)
- Missing metadata
- Timestamp inconsistencies
- File extension mismatch
- Suspicious future or legacy dates

### 🔐 SHA-256 Integrity Verification
- Generates secure hash for each image
- Ensures evidence integrity

### 📄 Forensic Report Generation
- Generates professional PDF reports
- Includes metadata, anomalies, timeline, and map data

### 📋 Chain of Custody
- Logs all forensic actions in CSV file
- Maintains investigation integrity

---

## 🛠️ Technologies Used
- Python
- PyQt5 (Desktop GUI)
- Pillow (Image processing)
- exifread (Metadata extraction)
- folium (Map visualization)
- reportlab (PDF generation)
- Flask (Optional web version)

---

## 📁 Project Structure
