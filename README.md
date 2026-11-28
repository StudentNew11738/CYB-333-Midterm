import os
import sys
import socket
import hashlib
import logging
def setup_logging():
"""Sets up an automated audit log trail for our operations."""
logging.basicConfig(
filename="pentest_operations.log",
filemode="a",
format="%(asctime)s [%(levelname)s] - %(message)s",
datefmt="%Y-%m-%d %H:%M:%S",
level=logging.INFO
)
logging.info("===== Offensive Toolkit Framework Initialized =====")
def network_prober(target_host, ports_to_scan):
"""
MODULE A: Network Enumeration
Sweeps a list of target ports on a host to identify open services.
"""
logging.info(f"Initiating network prober module against host: {target_host}")
for port in ports_to_scan:
try:
# Construct a clean socket connection node
scanner_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
scanner_socket.settimeout(1.5) # Guard rail against dead drops
# Execute connection check
status = scanner_socket.connect_ex((target_host, port))
if status == 0:
logging.info(f"DISCOVERY: Host {target_host} - Port {port} is OPEN.")
# Attempt an aggressive service banner grab
try:
# Send a generic probe packet to tease an app header response
scanner_socket.send(b"HEAD / HTTP/1.1\r
\r
")
banner = scanner_socket.recv(1024).decode('utf-8').strip()
if banner:
logging.info(f"BANNER GRAB [{target_host}:{port}]: {banner[:100]}")
except Exception:
# If service banner grab fails, don't crash; the port check is still valid
logging.warning(f"Could not extract application banner from port {port}.")
scanner_socket.close()
except socket.gaierror:
# Handle invalid hostnames or broken DNS resolution loops
logging.critical(f"Network Failure: Target host address '{target_host}' is unresolvable.")
return
except Exception as err:
logging.error(f"Error checking port {port} on host {target_host}: {str(err)}")
def hash_cracker(target_hash, wordlist_file_path):
"""
MODULE B: Scripted Cryptanalysis Dictionary Attack
Ingests an external plain text wordlist to resolve a target SHA-256 hash value.
"""
logging.info(f"Initiating hash cracker module targeting hash value: {target_hash}")
# PILLAR 2 CHECK: Does the source wordlist exist on the system disk?
if not os.path.exists(wordlist_file_path):
logging.error(f"Execution Error: Targeted wordlist file path missing: {wordlist_file_path}")
return
try:
# Open wordlist file stream safely
with open(wordlist_file_path, "r", encoding="utf-8", errors="ignore") as file_stream:
for raw_line in file_stream:
plain_text_word = raw_line.strip()
# Compute SHA-256 hex string out of current dictionary row word
computed_hash = hashlib.sha256(plain_text_word.encode("utf-8")).hexdigest()
# Evaluation verification match check
if computed_hash == target_hash:
logging.info(f"SUCCESS: Hash cracked! Target: {target_hash} -> Plaintext: {plain_text_word}")
print(f"[+] SUCCESS: Credential unmasked! Plaintext is: {plain_text_word}")
return True
logging.warning(f"Brute-force loop complete. Hash matches unresolvable inside wordlist: {wordlist_file_path}")
return False
except Exception as read_err:
logging.error(f"Fatal anomaly traversing credential wordlist stream: {str(read_err)}")
def main():
setup_logging()
# Simple CLI argument routing layout to keep things headless and unprompted
if len(sys.argv) < 2:
print("Usage Modes:")
print(" python pentest_toolkit.py probe <target_ip>")
print(" python pentest_toolkit.py crack <target_hash> <wordlist_file>")
sys.exit(1)
mode = sys.argv[1].lower()
if mode == "probe" and len(sys.argv) == 3:
target_ip = sys.argv[2]
# Standard target system evaluation port matrix (SSH, HTTP, HTTPS, RDP, SMB)
common_ports = [22, 80, 443, 3389, 445]
network_prober(target_ip, common_ports)
elif mode == "crack" and len(sys.argv) == 4:
target_hash_str = sys.argv[2]
wordlist_path = sys.argv[3]
hash_cracker(target_hash_str, wordlist_path)
else:
logging.error("Invalid toolkit routing code flags injected at execution runtime.")
sys.exit(1)
if __name__ == "__main__":
main()
