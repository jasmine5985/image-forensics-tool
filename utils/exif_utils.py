import exifread

def extract_exif(image_path):
    with open(image_path, 'rb') as f:
        tags = exifread.process_file(f)
    return tags