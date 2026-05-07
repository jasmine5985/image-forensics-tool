import folium
import os

def generate_map(lat, lon, output_dir="static/maps", filename="location_map.html"):
    """
    Creates an interactive map using folium based on latitude and longitude.
    Saves the map as an HTML file in the specified directory.
    """
    if lat is None or lon is None:
        return None
        
    try:
        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, filename)
        
        forensic_map = folium.Map(location=[lat, lon], zoom_start=15)
        
        folium.Marker(
            [lat, lon],
            popup="Image Origin",
            tooltip="Evidence GPS Coordinates",
            icon=folium.Icon(color="red", icon="info-sign")
        ).add_to(forensic_map)
        
        forensic_map.save(output_path)
        return os.path.abspath(output_path)
    except Exception as e:
        print(f"Error generating map: {e}")
        return None

def generate_multi_image_map(images_data):
    """
    Creates one combined forensic map for all analyzed images that have GPS coordinates.
    """
    gps_images = [img for img in images_data if img.get('lat') is not None and img.get('lon') is not None]
    
    if not gps_images:
        print("No GPS coordinates found in any analyzed images. Combined map not generated.")
        return None

    try:
        # Save map in reports folder
        output_dir = "reports"
        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, "combined_investigation_map.html")

        # Center map on the average coordinates
        avg_lat = sum(img['lat'] for img in gps_images) / len(gps_images)
        avg_lon = sum(img['lon'] for img in gps_images) / len(gps_images)
        
        combined_map = folium.Map(location=[avg_lat, avg_lon], zoom_start=10)
        
        for img in gps_images:
            popup_html = f"""
            <div style="font-family: Arial; font-size: 12px;">
                <b>Filename:</b> {img.get('filename')}<br/>
                <b>Timestamp:</b> {img.get('date_time')}<br/>
                <b>Lat:</b> {img.get('lat')}<br/>
                <b>Lon:</b> {img.get('lon')}<br/>
                <b>SHA-256 (Short):</b> {img.get('sha256', '')[:10]}...
            </div>
            """
            
            folium.Marker(
                [img['lat'], img['lon']],
                popup=folium.Popup(popup_html, max_width=300),
                tooltip=f"Evidence: {img.get('filename')}",
                icon=folium.Icon(color="blue", icon="camera", prefix="fa")
            ).add_to(combined_map)
            
        combined_map.save(output_path)
        return os.path.abspath(output_path)
    except Exception as e:
        print(f"Error generating multi-image map: {e}")
        return None