(Task 3)
#Project Overview
This project demonstrates the development of a secure file upload and download portal that ensures files remain protected:
At Rest → Using AES-256-GCM encryption.
In Transit → Using HTTPS (TLS/SSL).
The system includes token-based authentication, secure coding practices, and proper key management to simulate a real-world secure file handling application.

#Tech Stack
Language/Framework: Python (Flask)
Encryption: AES (via PyCryptodome)
Database: SQLite (for file metadata)
Other Tools: Git & GitHub, Postman/cURL for API testing
Security: HTTPS with self-signed certificate, environment variables for key storage

#Features
Upload files securely via web UI.
Download files securely with token-based authentication.
AES-256-GCM encryption for file storage.
HTTPS-enabled server for encrypted communication.
Secure filename sanitization to prevent directory traversal.
.gitignore exclusions for sensitive files (keys, certificates, database).

#Set up
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

#Generate Master Key
python3 - <<EOF
import base64, os
print(base64.b64encode(os.urandom(32)).decode())
EOF

#Generate SSL Certificates (Self-Signed)
openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes

#Run the Application
python3 app.py
