import csv
import os
import datetime

def log_evidence(filename, file_path, sha256_hash, action, investigator_name="Unknown"):
    """
    Logs chain of custody details into a CSV file.
    
    Fields logged:
    - timestamp
    - evidence filename
    - full file path
    - SHA-256 hash
    - action performed
    - investigator name
    """
    log_file = os.path.join("reports", "chain_of_custody_log.csv")
    os.makedirs(os.path.dirname(log_file), exist_ok=True)
    
    file_exists = os.path.isfile(log_file)
    
    timestamp = datetime.datetime.now().isoformat()
    
    with open(log_file, mode='a', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        
        # Write header if the file is new
        if not file_exists:
            writer.writerow(["Timestamp", "Filename", "File Path", "SHA-256 Hash", "Action", "Investigator"])
            
        writer.writerow([timestamp, filename, file_path, sha256_hash, action, investigator_name])
