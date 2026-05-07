import sys
import os
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QPushButton, QLabel, QFileDialog, 
                             QTableWidget, QTableWidgetItem, QHeaderView, QSplitter, 
                             QGroupBox, QTextEdit, QMessageBox, QListWidget, QListWidgetItem)
from PyQt5.QtCore import Qt, QUrl
from PyQt5.QtWebEngineWidgets import QWebEngineView

# Import our custom forensic modules
from utils.forensics_core import calculate_sha256, extract_exif_tags
from utils.gps_utils import extract_gps_coords
from utils.map_utils import generate_map, generate_multi_image_map
from utils.analysis import analyze_metadata
from utils.report_utils import generate_pdf_report
from utils.custody_logger import log_evidence

class ForensicMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Advanced Digital Image Forensics Tool")
        self.resize(1400, 900)
        
        self.all_evidence_data = [] # List to store data for all images
        self.current_index = -1
        
        self.initUI()

    def initUI(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # --- Top Section: Controls ---
        control_layout = QHBoxLayout()
        
        self.upload_btn = QPushButton("Select Images")
        self.upload_btn.setMinimumHeight(45)
        self.upload_btn.setStyleSheet("font-size: 14px; font-weight: bold; background-color: #0078D7; color: white; border-radius: 5px; padding: 10px;")
        self.upload_btn.clicked.connect(self.upload_images)

        self.report_btn = QPushButton("Generate Report")
        self.report_btn.setMinimumHeight(45)
        self.report_btn.setStyleSheet("font-size: 14px; font-weight: bold; background-color: #27ae60; color: white; border-radius: 5px; padding: 10px;")
        self.report_btn.setEnabled(False)
        self.report_btn.clicked.connect(self.generate_forensic_report)
        self.map_btn = QPushButton("Combined Map")
        self.map_btn.setMinimumHeight(45)
        self.map_btn.setStyleSheet("font-size: 14px; font-weight: bold; background-color: #8e44ad; color: white; border-radius: 5px; padding: 10px;")
        self.map_btn.setEnabled(False)
        self.map_btn.clicked.connect(self.generate_investigation_map)

        self.file_label = QLabel("No images selected")
        self.file_label.setStyleSheet("font-size: 14px; color: #555; padding-left: 10px;")
        
        control_layout.addWidget(self.upload_btn)
        control_layout.addWidget(self.report_btn)
        control_layout.addWidget(self.map_btn)
        control_layout.addWidget(self.file_label, 1)
        main_layout.addLayout(control_layout)
        
        # --- Middle Section: Splitter ---
        main_splitter = QSplitter(Qt.Horizontal)
        main_layout.addWidget(main_splitter, 1)
        
        # Left Panel: Evidence List & Timeline
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 0, 0)
        
        self.list_group = QGroupBox("Evidence Files")
        self.list_group.setStyleSheet("font-weight: bold;")
        list_layout = QVBoxLayout()
        self.evidence_list = QListWidget()
        self.evidence_list.setStyleSheet("font-weight: normal; font-size: 13px;")
        self.evidence_list.currentRowChanged.connect(self.display_selected_evidence)
        list_layout.addWidget(self.evidence_list)
        self.list_group.setLayout(list_layout)
        
        self.timeline_group = QGroupBox("Forensic Evidence Timeline")
        self.timeline_group.setStyleSheet("font-weight: bold;")
        timeline_layout = QVBoxLayout()
        self.timeline_box = QTextEdit()
        self.timeline_box.setReadOnly(True)
        self.timeline_box.setStyleSheet("background-color: #f9f9f9; font-weight: normal; font-size: 12px; font-family: 'Segoe UI', Arial;")
        timeline_layout.addWidget(self.timeline_box)
        self.timeline_group.setLayout(timeline_layout)
        
        left_layout.addWidget(self.list_group, 2)
        left_layout.addWidget(self.timeline_group, 1)
        
        # Center Panel: Metadata Table
        self.table_group = QGroupBox("Extracted EXIF Metadata")
        self.table_group.setStyleSheet("font-weight: bold;")
        table_layout = QVBoxLayout()
        self.metadata_table = QTableWidget()
        self.metadata_table.setColumnCount(2)
        self.metadata_table.setHorizontalHeaderLabels(["Tag", "Value"])
        self.metadata_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.metadata_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.metadata_table.setAlternatingRowColors(True)
        self.metadata_table.setStyleSheet("font-weight: normal; font-family: Consolas, monospace;")
        table_layout.addWidget(self.metadata_table)
        self.table_group.setLayout(table_layout)
        
        # Right Panel: Forensics & Map
        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)
        right_layout.setContentsMargins(0, 0, 0, 0)
        
        # Forensic Panel
        self.forensic_group = QGroupBox("Forensic Analysis Panel")
        self.forensic_group.setStyleSheet("font-weight: bold;")
        forensic_layout = QVBoxLayout()
        
        self.hash_label = QLabel("SHA-256 Hash: N/A")
        self.hash_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.hash_label.setStyleSheet("font-weight: bold; color: #d35400; font-family: Consolas, monospace; padding: 5px;")
        
        self.alert_box = QTextEdit()
        self.alert_box.setReadOnly(True)
        self.alert_box.setStyleSheet("background-color: #fcfcfc; font-weight: normal; font-family: 'Segoe UI', Arial; font-size: 13px;")
        
        forensic_layout.addWidget(self.hash_label)
        forensic_layout.addWidget(QLabel("Anomaly Alerts:"))
        forensic_layout.addWidget(self.alert_box)
        self.forensic_group.setLayout(forensic_layout)
        
        # Map View
        self.map_group = QGroupBox("Geolocation Evidence")
        self.map_group.setStyleSheet("font-weight: bold;")
        map_layout = QVBoxLayout()
        self.web_view = QWebEngineView()
        map_layout.addWidget(self.web_view)
        self.map_group.setLayout(map_layout)
        
        right_layout.addWidget(self.forensic_group, 1)
        right_layout.addWidget(self.map_group, 2)
        
        # Add to Splitter
        main_splitter.addWidget(left_panel)
        main_splitter.addWidget(self.table_group)
        main_splitter.addWidget(right_widget)
        
        # Set initial Splitter ratio
        main_splitter.setSizes([250, 400, 700])
        
        # Status Label for Map
        self.map_status_label = QLabel("")
        self.map_status_label.setStyleSheet("color: #8e44ad; font-weight: bold; font-size: 11px;")
        map_layout.addWidget(self.map_status_label)

    def upload_images(self):
        options = QFileDialog.Options()
        file_paths, _ = QFileDialog.getOpenFileNames(
            self, "Select Evidence Images", "", 
            "Image Files (*.jpg *.jpeg *.png *.tif *.tiff);;All Files (*)", options=options
        )
        
        if file_paths:
            self.file_label.setText(f"{len(file_paths)} images selected")
            self.process_multiple_images(file_paths)

    def process_multiple_images(self, file_paths):
        self.all_evidence_data = []
        self.evidence_list.clear()
        
        for path in file_paths:
            filename = os.path.basename(path)
            file_hash = calculate_sha256(path)
            exif_data = extract_exif_tags(path)
            alerts = analyze_metadata(exif_data, image_path=path)
            lat, lon = extract_gps_coords(exif_data)
            
            # Determine timestamp
            date_time = "Unknown timestamp"
            if exif_data:
                date_time = exif_data.get('EXIF DateTimeOriginal') or exif_data.get('Image DateTime') or "Unknown timestamp"

            evidence_item = {
                "filename": filename,
                "path": path,
                "sha256": file_hash,
                "exif": exif_data,
                "lat": lat,
                "lon": lon,
                "alerts": alerts,
                "date_time": str(date_time)
            }
            self.all_evidence_data.append(evidence_item)
            
            # Log analysis action
            log_evidence(
                filename=filename,
                file_path=path,
                sha256_hash=file_hash,
                action="Batch Analysis via Desktop Tool",
                investigator_name="Desktop User"
            )

        # Sort all evidence by timestamp for the timeline
        self.all_evidence_data.sort(key=lambda x: x["date_time"] if x["date_time"] != "Unknown timestamp" else "9999")
        
        # Repopulate list widget and build timeline summary
        timeline_html = "<div style='font-family:sans-serif;'>"
        for index, data in enumerate(self.all_evidence_data):
            list_item = QListWidgetItem(f"{data['filename']} ({data['date_time']})")
            self.evidence_list.addItem(list_item)
            
            # Add to timeline summary
            color = "#2c3e50"
            if "Unknown" in data['date_time']: color = "gray"
            timeline_html += f"<p><b>{data['date_time']}</b><br/><span style='color:{color};'>{data['filename']}</span></p><hr style='border:0; border-top:1px solid #eee;'/>"
        
        timeline_html += "</div>"
        self.timeline_box.setHtml(timeline_html)

        if self.all_evidence_data:
            self.evidence_list.setCurrentRow(0)
            self.report_btn.setEnabled(True)
            self.map_btn.setEnabled(True)
            
            # 7. Generate and Show Combined Map if multiple GPS images exist
            gps_count = len([img for img in self.all_evidence_data if img.get('lat') is not None])
            if gps_count > 1:
                map_path = generate_multi_image_map(self.all_evidence_data)
                if map_path:
                    self.web_view.setUrl(QUrl.fromLocalFile(map_path))
                    self.map_status_label.setText(f"Showing Combined Investigation Map ({gps_count} locations)")
            else:
                self.map_status_label.setText("")

    def display_selected_evidence(self, index):
        if index < 0 or index >= len(self.all_evidence_data):
            return
            
        self.current_index = index
        data = self.all_evidence_data[index]
        
        self.hash_label.setText(f"SHA-256 Hash: {data['sha256']}")
        self.populate_table(data['exif'])
        self.display_alerts(data['alerts'])
        
        if data['lat'] is not None and data['lon'] is not None:
            map_path = generate_map(data['lat'], data['lon'], filename=f"map_{data['filename']}.html")
            if map_path and os.path.exists(map_path):
                self.web_view.setUrl(QUrl.fromLocalFile(map_path))
                self.map_status_label.setText(f"Showing location for: {data['filename']}")
            else:
                self.web_view.setHtml("<h3 style='color:red; text-align:center;'>Error generating map.</h3>")
                self.map_status_label.setText("")
        else:
            self.web_view.setHtml(
                "<div style='display:flex; justify-content:center; align-items:center; height:100%;'>"
                "<h3 style='color:gray; font-family:sans-serif;'>No GPS Data Available.</h3>"
                "</div>"
            )
            self.map_status_label.setText("No GPS data for this file.")

    def generate_forensic_report(self):
        if self.current_index < 0:
            QMessageBox.warning(self, "Error", "No image selected. Please select an image to generate a report.")
            return
            
        data = self.all_evidence_data[self.current_index]
        try:
            log_evidence(
                filename=data["filename"], file_path=data["path"], sha256_hash=data["sha256"],
                action="Generated Forensic PDF Report via Desktop Tool", investigator_name="Desktop User"
            )
            report_path = generate_pdf_report(
                filename=data["filename"],
                file_path=data["path"],
                sha256_hash=data["sha256"],
                exif_data=data["exif"],
                lat=data["lat"],
                lon=data["lon"],
                alerts=data["alerts"],
                all_evidence=self.all_evidence_data
            )
            QMessageBox.information(self, "Success", f"Forensic report generated successfully!\n\nPath: {report_path}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to generate report: {str(e)}")

    def generate_investigation_map(self):
        if not self.all_evidence_data:
            return
            
        map_path = generate_multi_image_map(self.all_evidence_data)
        if map_path:
            self.web_view.setUrl(QUrl.fromLocalFile(map_path))
            gps_count = len([img for img in self.all_evidence_data if img.get('lat') is not None])
            self.map_status_label.setText(f"Showing Combined Investigation Map ({gps_count} locations)")
            QMessageBox.information(self, "Map Generated", f"Combined investigation map created successfully!\n\nPath: {map_path}")
        else:
            QMessageBox.warning(self, "No GPS Data", "None of the analyzed images contain GPS coordinates. Combined map could not be generated.")

    def populate_table(self, exif_data):
        self.metadata_table.setRowCount(0)
        if not exif_data or "Error" in exif_data: return
        self.metadata_table.setRowCount(len(exif_data))
        row = 0
        for key, value in exif_data.items():
            item_key = QTableWidgetItem(str(key))
            item_val = QTableWidgetItem(str(value))
            item_key.setFlags(item_key.flags() ^ Qt.ItemIsEditable)
            item_val.setFlags(item_val.flags() ^ Qt.ItemIsEditable)
            self.metadata_table.setItem(row, 0, item_key)
            self.metadata_table.setItem(row, 1, item_val)
            row += 1

    def display_alerts(self, alerts):
        html_content = "<ul style='margin-top: 5px; padding-left: 20px;'>"
        for alert in alerts:
            color = "#333"; icon = "ℹ️"
            if alert["type"] == "CRITICAL": color = "red"; icon = "⚠️"
            elif alert["type"] == "WARNING": color = "darkorange"; icon = "🚧"
            elif alert["type"] == "SUCCESS": color = "green"; icon = "✅"
            html_content += f"<li style='margin-bottom: 5px;'><b style='color:{color};'>[{alert['type']}] {icon}</b> {alert['message']}</li>"
        html_content += "</ul>"
        self.alert_box.setHtml(html_content)

if __name__ == '__main__':
    app = QApplication(sys.argv)
    app.setStyle("Fusion") 
    window = ForensicMainWindow()
    window.show()
    sys.exit(app.exec_())
