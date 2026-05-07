def convert_to_decimal(coord_str):
    """
    Converts an EXIF GPS coordinates string (e.g., '[40, 42, 4627/100]') 
    into decimal degrees.
    """
    try:
        if not coord_str or not isinstance(coord_str, str):
            return None
            
        # Clean the string and split by comma
        coord_str = coord_str.strip('[] ')
        parts = coord_str.split(',')
        
        if len(parts) != 3:
            return None
            
        def parse_part(part):
            part = part.strip()
            if '/' in part:
                num, den = part.split('/')
                return float(num) / float(den) if float(den) != 0 else 0.0
            return float(part)
            
        d = parse_part(parts[0])
        m = parse_part(parts[1])
        s = parse_part(parts[2])
        
        return d + (m / 60.0) + (s / 3600.0)
    except Exception:
        return None


def extract_gps_coords(exif_data):
    """
    Extracts and converts GPS coordinates from the exif_data dictionary.
    Returns a tuple of (latitude, longitude) or (None, None).
    """
    try:
        if not exif_data:
            return None, None
            
        gps_lat = exif_data.get('GPS GPSLatitude')
        gps_lat_ref = exif_data.get('GPS GPSLatitudeRef')
        gps_lon = exif_data.get('GPS GPSLongitude')
        gps_lon_ref = exif_data.get('GPS GPSLongitudeRef')

        if not (gps_lat and gps_lat_ref and gps_lon and gps_lon_ref):
            return None, None

        lat = convert_to_decimal(gps_lat)
        lon = convert_to_decimal(gps_lon)

        if lat is None or lon is None:
            return None, None

        if str(gps_lat_ref).strip() != "N":
            lat = -lat
        if str(gps_lon_ref).strip() != "E":
            lon = -lon

        return lat, lon
    except Exception:
        return None, None