# WordPress Security Scanner

A toolset for scanning Linux servers hosting WordPress installations for suspicious files, malware patterns, and security misconfigurations.

## Contents

- **wordpress-scan.sh** – Main security scanner (PHP backdoors, malware patterns, risky file attributes)
- **convert2csv.py** – Converts scan report output to CSV format

## Requirements

- Bash (Linux/macOS)
- Python 3 (for CSV conversion)

## Usage

### Scan WordPress Installation

```bash
./wordpress-scan.sh [-d directory] [-o report.txt] [-v] [directory]
```

| Option | Description                                                |
| ------ | ---------------------------------------------------------- |
| `-d`   | Root directory to scan (default: `/var/www/html`)          |
| `-o`   | Write report to file                                       |
| `-v`   | Verbose – show matching code snippets for malware patterns |
| `-h`   | Show help                                                  |

**Examples:**

```bash
./wordpress-scan.sh
./wordpress-scan.sh -d /var/www/html -o report.txt
./wordpress-scan.sh -d /var/www/html -o report.txt -v
```

### Convert Report to CSV

```bash
python convert2csv.py
```

Expects `report.txt` in the current directory (from `-o report.txt`). Writes `report.csv` with columns: `category`, `severity`, `file_path`, `modified_date`.

## What the Scanner Detects

| Check | Description                                                                         |
| ----- | ----------------------------------------------------------------------------------- |
| 1     | PHP files in `wp-content/uploads` (should never exist)                              |
| 2     | Files with suspicious names (c99, r57, shell, wso, b374k, etc.)                     |
| 3     | PHP files containing malware patterns (`eval`, `base64_decode`, `shell_exec`, etc.) |
| 4     | World-writable PHP files                                                            |
| 5     | PHP files modified in the last 7 days                                               |
| 6     | Hidden PHP files (e.g. `.something.php`)                                            |
| 7     | Double extensions (e.g. `.php.jpg`, `.jpg.php`)                                     |

## Output

- **Console**: Colorized output (red for findings, yellow for section headers)
- **Report file**: Plain text suitable for archival and CSV conversion
- **CSV**: Structured data for filtering, sorting, or import into other tools
