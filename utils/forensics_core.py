import hashlib
import exifread
import os

def calculate_sha256(image_path):
    """
    Calculate the SHA-256 hash of an image file to ensure evidence integrity
    and establish the chain of custody.
    """
    if not os.path.exists(image_path):
        return None

    sha256_hash = hashlib.sha256()
    try:
        with open(image_path, "rb") as f:
            # Read and update hash string value in blocks of 4K
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        return f"Error calculating hash: {str(e)}"

def extract_exif_tags(image_path):
    """
    Extract all EXIF tags from an image using the exifread library.
    """
    if not os.path.exists(image_path):
        return None

    exif_data = {}
    try:
        with open(image_path, "rb") as f:
            tags = exifread.process_file(f)
            
            for tag in tags.keys():
                # Filter out raw byte thumbnails or very large unreadable values
                if tag not in ('JPEGThumbnail', 'TIFFThumbnail', 'Filename', 'EXIF MakerNote'):
                    exif_data[tag] = str(tags[tag])
                    
        return exif_data
    except Exception as e:
        return {"Error": f"Failed to extract EXIF data: {str(e)}"}
