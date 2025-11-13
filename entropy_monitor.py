import os
import json
import time
import sys
import math
from collections import Counter
from datetime import datetime

# --- CONFIGURATION ---
HISTORY_FILENAME = '.entropy_history.json'
SCAN_INTERVAL_SECONDS = 5  # How often to scan the directory
# Extensions to monitor for content-based analysis
# Note: For text files, the byte-based entropy is used for maximum precision.
TEXT_FILE_EXTENSIONS = ('.txt', '.md', '.log', '.py', '.js', '.html', '.css', '.ini', '.cfg', '.xml')
# Entropy Threshold for HIGH ALERT (English text is typically 4.5-5.5 bits/char)
# High-entropy data (like encrypted data) approaches 8.0 bits/byte
HIGH_ENTROPY_THRESHOLD = 7.0 
# ---------------------

def calculate_shannon_entropy(content_bytes):
    """
    Calculates the Shannon entropy of the file content (in bits per byte).
    A value close to 8.0 indicates high randomness (e.g., encrypted data).
    This function now operates on raw bytes for precision.
    """
    if not content_bytes:
        return 0.0

    # 1. Count the frequency of each byte (0-255)
    byte_counts = Counter(content_bytes)
    total_length = len(content_bytes)
    
    # 2. Calculate probability and apply the Shannon entropy formula
    entropy = 0.0
    for count in byte_counts.values():
        probability = count / total_length
        # H = - sum(p * log2(p))
        entropy -= probability * math.log2(probability)
        
    return entropy

def get_file_info(filepath):
    """
    Retrieves the raw content bytes, size, and modification timestamp of a file.
    Opens file in binary mode ('rb') for accurate byte-based entropy analysis.
    """
    try:
        size = os.path.getsize(filepath)
        mtime = os.path.getmtime(filepath)
        # Read content in binary mode
        with open(filepath, 'rb') as f:
            content_bytes = f.read()
        return content_bytes, size, mtime
    except IOError as e:
        print(f"Error reading file {filepath}: {e}")
        return None

def load_history(history_filepath):
    """
    Loads the last known file state. Note: Since content is stored as bytes,
    it is base64 encoded when saved to JSON, but for this simple version, 
    we rely on the size/mtime check and recalculate entropy on load if needed.
    (Keeping content storage simple as raw string, which will be implicitly handled 
    when loaded from JSON and compared against new bytes.)
    """
    if not os.path.exists(history_filepath):
        return {}
    try:
        with open(history_filepath, 'r') as f:
            # Load the history. The content will be a string representation of bytes (base64 or similar)
            # if the file was purely binary, but since we are comparing size/mtime first, 
            # and content only if metadata changes, we keep the history structure simple.
            data = json.load(f)
            # Convert content back to bytes for comparison
            for filepath, info in data.items():
                if isinstance(info.get('content'), str):
                     # Simple conversion: JSON saves bytes as a string representation, we convert it back
                     # This simplified approach relies heavily on metadata check first!
                     try:
                         info['content'] = info['content'].encode('latin-1')
                     except AttributeError:
                         pass # It's already bytes or a different type
            return data
    except json.JSONDecodeError:
        print(f"Warning: History file ({HISTORY_FILENAME}) is corrupted. Starting fresh.")
        return {}
    except Exception as e:
        print(f"Error loading history: {e}")
        return {}

def save_history(history_filepath, current_state):
    """Saves the current file state to the history JSON file."""
    # JSON cannot serialize bytes directly, so we prepare a copy where content is converted to a JSON-safe string.
    json_safe_state = {}
    for filepath, info in current_state.items():
        json_safe_info = info.copy()
        # Convert bytes content to a string (using latin-1 for safe byte -> char conversion)
        if isinstance(json_safe_info.get('content'), bytes):
            json_safe_info['content'] = json_safe_info['content'].decode('latin-1', errors='ignore')
        json_safe_state[filepath] = json_safe_info
    
    try:
        with open(history_filepath, 'w') as f:
            # Use sort_keys=True for consistent storage, improving readability
            json.dump(json_safe_state, f, indent=4, sort_keys=True)
    except Exception as e:
        print(f"Error saving history: {e}")

def scan_directory(monitored_dir, last_known_state):
    """
    Scans the directory, detects changes based on metadata, calculates entropy
    for modified files, and generates the new state.

    Returns:
        tuple: (list of alerts, new state dictionary)
    """
    current_state = {}
    alerts = []
    current_files = set()

    # --- Step 1: Scan, Compare Metadata, and Analyze Modifications ---
    for root, _, files in os.walk(monitored_dir):
        # Exclude the history file itself
        if HISTORY_FILENAME in files:
            files.remove(HISTORY_FILENAME)
        
        for filename in files:
            # Only check files with monitored extensions
            if filename.endswith(TEXT_FILE_EXTENSIONS):
                filepath = os.path.join(root, filename)
                current_files.add(filepath)
                
                info = get_file_info(filepath)
                if info is None:
                    continue 

                new_content_bytes, new_size, new_mtime = info
                relative_path = os.path.relpath(filepath, monitored_dir)

                # Prepare the current state entry
                current_state[filepath] = {
                    'content': new_content_bytes,
                    'size': new_size,
                    'mtime': new_mtime
                }

                if filepath not in last_known_state:
                    # New file added
                    alerts.append(f"[ADDED]: {relative_path} (Size: {new_size} bytes)")
                else:
                    old_info = last_known_state[filepath]
                    
                    # Use size and mtime for fast modification detection (Metadata Check)
                    if old_info['size'] != new_size or old_info['mtime'] != new_mtime:
                        
                        # Metadata changed, now check content for a true update
                        # NOTE: Old content might be stored as string in history, convert to compare
                        old_content_bytes = old_info['content'] if isinstance(old_info['content'], bytes) else old_info['content'].encode('latin-1', errors='ignore')
                        
                        if old_content_bytes != new_content_bytes:
                            
                            # Content changed, calculate entropy (Content Analysis)
                            entropy = calculate_shannon_entropy(new_content_bytes)
                            
                            alert_type = "[MODIFIED]"
                            # Check against the HIGH_ENTROPY_THRESHOLD
                            if entropy > HIGH_ENTROPY_THRESHOLD:
                                alert_type = "🚨 HIGH ENTROPY WARNING 🚨"
                            
                            alerts.append(
                                f"{alert_type}: {relative_path} (Size: {new_size} bytes, Entropy: {entropy:.4f} bits/byte)"
                            )

    # --- Step 2: Check for Deleted files ---
    for filepath in last_known_state:
        if filepath not in current_files:
            relative_path = os.path.relpath(filepath, monitored_dir)
            alerts.append(f"[DELETED]: {relative_path}")
            
    return alerts, current_state

def main():
    """Main execution loop for the entropy file monitor."""
    if len(sys.argv) < 2:
        print("Usage: python entropy_monitor.py <directory_to_monitor>")
        sys.exit(1)

    monitored_dir = os.path.abspath(sys.argv[1])
    history_filepath = os.path.join(monitored_dir, HISTORY_FILENAME)

    if not os.path.isdir(monitored_dir):
        print(f"Error: Directory not found or is not a directory: {monitored_dir}")
        sys.exit(1)

    print(f"--- Starting Entropy Monitor ({HIGH_ENTROPY_THRESHOLD:.1f} bit threshold) ---")
    print(f"Monitoring: {monitored_dir}")
    print(f"Scan Interval: {SCAN_INTERVAL_SECONDS} seconds")
    print("-" * 55)

    # Load initial history
    last_known_state = load_history(history_filepath)
    
    if last_known_state:
        print(f"Loaded history with {len(last_known_state)} files.")
    
    # Perform an initial scan and save the state
    initial_alerts, last_known_state = scan_directory(monitored_dir, last_known_state)
    save_history(history_filepath, last_known_state)
    
    if initial_alerts:
        print(f"\n--- Initial Scan Detected Changes ({len(initial_alerts)} lines) ---")
        for alert in initial_alerts:
            print(alert)
        print("-" * 55)
    else:
        print("Initial scan complete. Everything quiet.")

    try:
        while True:
            time.sleep(SCAN_INTERVAL_SECONDS)
            
            alerts, current_state = scan_directory(monitored_dir, last_known_state)
            
            if alerts:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                print(f"\n\n🚨🚨 ACTIVITY DETECTED at {timestamp} 🚨🚨")
                for alert in alerts:
                    print(f"  > {alert.strip()}")
                print("--------------------------------------------------")
                
                # Save the new state to the history file
                save_history(history_filepath, current_state)
                last_known_state = current_state # Update history for next comparison
            else:
                sys.stdout.write('.')
                sys.stdout.flush() # Forces the period to print immediately

    except KeyboardInterrupt:
        print("\n\nMonitor stopped by user. Goodbye!")
        sys.exit(0)

if __name__ == "__main__":
    main()