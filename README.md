# **Ransomware Entropy Monitor (entropy_monitor.py)**

This Python script is designed to proactively monitor a designated directory for unauthorized or malicious file modifications, with a specific focus on detecting the signature behavior of ransomware: **file encryption**.

It achieves this by combining a traditional file change monitor with a **Shannon Entropy** analysis of modified file content.

## **💡 How It Detects Ransomware**

Ransomware works by encrypting files, which makes their content appear completely random. The randomness of data is measured using **byte-based Shannon Entropy**, resulting in a score in "bits per byte" (a maximum of 8.0). This method is highly reliable regardless of the original file encoding (ASCII, UTF-8, etc.).

| Data Type | Typical Entropy Score (bits/byte) | Significance |
| :---- | :---- | :---- |
| **Normal Text (e.g., English)** | \~4.5 to 5.5 | Low randomness, highly predictable byte distribution. |
| **Encrypted/Compressed Data** | **\~7.0 to 8.0** | High randomness, nearly uniform byte distribution, the signature of encryption. |

The script flags any file modification whose content entropy exceeds the configurable HIGH\_ENTROPY\_THRESHOLD (default is **7.0 bits/byte**) as a potential threat.

## **🛠️ Requirements**

* Python 3.x  
* No external libraries required (uses only standard libraries like os, json, math, sys).

## **🚀 How to Run**

1. Save the code from entropy\_monitor.py into a file named entropy\_monitor.py.  
2. Open your terminal or command prompt.  
3. Execute the script, providing the path to the directory you wish to monitor as a command-line argument:  
   python entropy\_monitor.py /path/to/my/important/documents

   *Replace /path/to/my/important/documents with the actual directory.*

## **⚙️ Configuration**

You can adjust the script's behavior by modifying the variables at the top of the entropy\_monitor.py file:

| Variable | Description | Default |
| :---- | :---- | :---- |
| SCAN\_INTERVAL\_SECONDS | The delay between directory scans. | 5 |
| TEXT\_FILE\_EXTENSIONS | A tuple of file extensions to monitor for entropy analysis. | ('.txt', '.md', ...) |
| HIGH\_ENTROPY\_THRESHOLD | The entropy score above which a **HIGH ENTROPY WARNING** is issued. | 7.0 |
| HISTORY\_FILENAME | The hidden file used to store the last known state of monitored files. | '.entropy\_history.json' |

## **📁 Hidden History File**

When the script runs for the first time, it creates a hidden file named .entropy\_history.json (or whatever is defined in HISTORY\_FILENAME) inside the monitored directory.

**Do not delete this file while the monitor is running.** It is essential for tracking file size, modification time, and previous content to accurately detect and analyze changes.

### **Output Key**

* .: Printed when a scan is performed and no changes are detected.  
* \[ADDED\]: A new file matching the extensions was found.  
* \[DELETED\]: A file previously tracked is now missing.  
* \[MODIFIED\]: A file's metadata (size or timestamp) changed, and its entropy was calculated, resulting in a low score (normal edit).  
* **🚨 HIGH ENTROPY WARNING 🚨**: A file was modified, and its calculated entropy is greater than the threshold (7.0 bits/byte), indicating potential encryption.
