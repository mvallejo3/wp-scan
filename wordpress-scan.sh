#!/bin/bash
#
# WordPress Server Security Scanner
# Scans for suspicious files on a Linux server hosting WordPress
#

set -euo pipefail

# Default scan root (override with -d or positional arg)
SCAN_ROOT="/var/www/html"
REPORT_FILE=""
VERBOSE=0

# Colors
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m'

usage() {
    echo "Usage: $0 [-d directory] [-o report.txt] [-v] [directory]"
    echo "  -d  Root directory to scan (default: /var/www/html)"
    echo "  -o  Write report to file"
    echo "  -v  Verbose output"
    exit 1
}

while getopts "d:o:vh" opt; do
    case $opt in
        d) SCAN_ROOT="$OPTARG" ;;
        o) REPORT_FILE="$OPTARG" ;;
        v) VERBOSE=1 ;;
        h) usage ;;
        *) usage ;;
    esac
done

shift $((OPTIND - 1))
[[ -n "${1:-}" ]] && SCAN_ROOT="$1"

log() { echo -e "$*"; }
report() {
    if [[ -n "$REPORT_FILE" ]]; then
        echo "$*" >> "$REPORT_FILE"
    fi
    log "$*"
}

[[ ! -d "$SCAN_ROOT" ]] && { log "${RED}Error: $SCAN_ROOT does not exist${NC}"; exit 1; }

if [[ -n "$REPORT_FILE" ]]; then
    : > "$REPORT_FILE"
    report "WordPress Security Scan Report - $(date)"
    report "Scan root: $SCAN_ROOT"
    report "=========================================="
fi

# 1. PHP files in wp-content/uploads (major red flag)
report "\n${YELLOW}[1] PHP files in wp-content/uploads (should not exist):${NC}"
UPLOADS="$SCAN_ROOT/wp-content/uploads"
if [[ -d "$UPLOADS" ]]; then
    find "$UPLOADS" -type f -name "*.php" 2>/dev/null | while read -r f; do
        report "${RED}  SUSPICIOUS: $f${NC}"
    done
else
    report "  (uploads dir not found)"
fi

# 2. Files with suspicious names
report "\n${YELLOW}[2] Files with suspicious names:${NC}"
SUSPICIOUS_NAMES="c99|r57|shell|backdoor|hack|eval|base64|wso|b374k|FilesMan|alfa"
find "$SCAN_ROOT" -type f \( -name "*.php" -o -name "*.phtml" \) 2>/dev/null | while read -r f; do
    base=$(basename "$f")
    if echo "$base" | grep -qiE "$SUSPICIOUS_NAMES"; then
        report "${RED}  SUSPICIOUS: $f${NC}"
    fi
done

# 3. PHP files containing common malware patterns
report "\n${YELLOW}[3] PHP files with malware code patterns:${NC}"
PATTERNS='eval\s*\(\s*\$_|base64_decode\s*\(\s*\$|gzinflate\s*\(|assert\s*\(\s*\$|system\s*\(\s*\$|passthru\s*\(|shell_exec\s*\(|preg_replace\s*\(.*\/e|create_function\s*\(|call_user_func\s*\(\s*\$_|\\x[0-9a-fA-F]{2}\s*\\x'
find "$SCAN_ROOT" -type f -name "*.php" 2>/dev/null | while read -r f; do
    if grep -qE "$PATTERNS" "$f" 2>/dev/null; then
        report "${RED}  POTENTIAL: $f${NC}"
        [[ $VERBOSE -eq 1 ]] && grep -nE "$PATTERNS" "$f" | head -3 | sed 's/^/    /'
    fi
done

# 4. World-writable PHP files
report "\n${YELLOW}[4] World-writable PHP files:${NC}"
find "$SCAN_ROOT" -type f -name "*.php" -perm -0002 2>/dev/null | while read -r f; do
    report "${RED}  INSECURE: $f${NC}"
done

# 5. Recently modified files (last 7 days) - optional flag
report "\n${YELLOW}[5] PHP files modified in last 7 days:${NC}"
find "$SCAN_ROOT" -type f -name "*.php" -mtime -7 2>/dev/null | head -50 | while read -r f; do
    mtime=$(stat -c '%y' "$f" 2>/dev/null | cut -d. -f1)
    report "  $f (modified: $mtime)"
done

# 6. Hidden PHP files in web dirs
report "\n${YELLOW}[6] Hidden PHP files (.*.php):${NC}"
find "$SCAN_ROOT" -type f -name ".*.php" 2>/dev/null | while read -r f; do
    report "${RED}  HIDDEN: $f${NC}"
done

# 7. Double extensions
report "\n${YELLOW}[7] Files with double extensions (e.g. .php.jpg):${NC}"
find "$SCAN_ROOT" -type f \( -name "*.php.*" -o -name "*.*.php" \) 2>/dev/null | while read -r f; do
    report "${RED}  SUSPICIOUS: $f${NC}"
done

report "\n${GREEN}Scan complete. Review findings above.${NC}"
