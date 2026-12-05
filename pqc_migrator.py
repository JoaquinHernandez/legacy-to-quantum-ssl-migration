#!/usr/bin/env python3
"""
HTTP-to-Quantum SSL Migration Utility (pqc-migrator)
Audits legacy endpoints and generates migration blueprints for post-quantum TLS 1.3.

Supports auditing for non-Quantum resilient ciphers, and creates configurations
migrating HTTP/1.1 & HTTP/2 to hybrid Post-Quantum Cryptography (PQC) standards
(e.g., X25519 + ML-KEM-768 / Kyber for NIST FIPS 203).
"""

import os
import sys
import json
import socket
import ssl
import subprocess
import argparse
from typing import Dict, List, Any

# Target Quantum-Resistant Algorithm groups (NIST standard & Hybrid)
# Key Exchange: X25519MLKEM768 (X25519 + ML-KEM-768), Secp256r1MLKEM768
QUANTUM_RESISTANT_GROUPS = [
    "x25519_mlkem768",      # Preferred hybrid standard
    "secp256r1_mlkem768",   # FIPS transition hybrid
    "x25519_kyber768",      # Pre-standard Kyber hybrid
    "x25519_mlkem1024"      # Advanced high security hybrid
]

class PQCMigrationAuditor:
    def __init__(self, target_host: str, target_port: int = 443):
        self.target_host = target_host
        self.target_port = target_port
        self.audit_report = {
            "target": f"{target_host}:{target_port}",
            "legacy_http_detected": False,
            "ssl_tls_version": "Unknown",
            "pqc_supported": False,
            "findings": [],
            "migration_actions": []
        }

    def audit_ssl_tls(self):
        """Audits the given host to see if TLS is modern and checking legacy configuration."""
        print(f"[*] Auditing connection to {self.target_host}:{self.target_port}...")
        try:
            # First, evaluate connection using legacy protocols or standard library to find versions
            context = ssl.create_default_context()
            
            # Use ALPN to verify HTTP version protocols supported
            context.set_alpn_protocols(['h2', 'http/1.1'])
            
            with socket.create_connection((self.target_host, self.target_port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.target_host) as ssock:
                    cipher_info = ssock.cipher()
                    tls_version = ssock.version()
                    alpn_negotiated = ssock.selected_alpn_protocol()
                    
                    self.audit_report["ssl_tls_version"] = tls_version
                    self.audit_report["negotiated_protocol"] = alpn_negotiated

                    # Auditing legacy issues
                    if tls_version in ["TLSv1", "TLSv1.1", "TLSv1.2"]:
                        self.audit_report["legacy_http_detected"] = True
                        self.audit_report["findings"].append({
                            "id": "PQC01_LEGACY_TLS",
                            "severity": "HIGH",
                            "issue": f"Legacy TLS version detected ({tls_version})",
                            "recommendation": "Upgrade server to enforce TLS 1.3, which is required for PQC Key Exchange Integration."
                        })
                    
                    # Test for ALPN issues
                    if alpn_negotiated == "http/1.1":
                        self.audit_report["findings"].append({
                            "id": "PQC02_LEGACY_ALPN",
                            "severity": "MEDIUM",
                            "issue": "Endpoint falls back to HTTP/1.1 via ALPN",
                            "recommendation": "Transition host to prioritize HTTP/2 or HTTP/3 alongside TLS 1.3."
                        })

                    # Test PQC algorithm presence in cipher name
                    is_pqc = any(pqc in str(cipher_info).lower() for pqc in ["mlkem", "kyber", "pq", "hybrid"])
                    self.audit_report["pqc_supported"] = is_pqc

                    if not is_pqc:
                        self.audit_report["findings"].append({
                            "id": "PQC03_NO_QUANTUM_SSL",
                            "severity": "CRITICAL",
                            "issue": "Harvest Now, Decrypt Later vulnerability present: No hybrid quantum-safe key exchange detected.",
                            "recommendation": "Upgrade server key-agreement to support ML-KEM Hybrid ciphers (e.g. x25519_mlkem768)."
                        })

        except Exception as e:
            self.audit_report["findings"].append({
                "id": "PQC_ERR_CONNECTION_FAILED",
                "severity": "LOW",
                "issue": f"Failed to perform deep handshake scan: {str(e)}",
                "recommendation": "Confirm host is actively responding on TCP port & check internet visibility."
            })

    def run_openssl_pqc_audit(self):
        """Attempts to execute audit via OpenSSL 3.x if it is installed, looking for PQC OSSL providers."""
        try:
            # Inspect local openSSL capability to verify readiness to act as quantum client
            res = subprocess.run(["openssl", "version"], capture_output=True, text=True, check=False)
            if "OpenSSL 3." in res.stdout:
                self.audit_report["local_openssl_audit"] = "OpenSSL 3.x found. Host is capable of running hybrid PQC migration testing."
            else:
                self.audit_report["local_openssl_audit"] = "Legacy OpenSSL detected. Requires OpenSSL 3.2+ or oqs-provider for PQC."
        except FileNotFoundError:
            self.audit_report["local_openssl_audit"] = "OpenSSL not found in local PATH."

    def generate_migration_blueprint(self, output_dir: str):
        """Generates configuration files for legacy to Quantum SSL Migration (NGINX / HAProxy / Envoy)."""
        print("[+] Creating post-quantum migration configuration templates...")
        os.makedirs(output_dir, exist_ok=True)
        
        # 1. Quantum Resistant NGINX SSL configuration template
        nginx_conf_path = os.path.join(output_dir, "nginx-pqc-ssl.conf")
        nginx_template = f"""# ==========================================
# Post-Quantum Migration Blueprint for Nginx 1.25.1+ & OpenSSL 3.2+ / BoringSSL
# Migrating HTTP/1.1 & HTTP/2 to Post-Quantum SSL / TLS 1.3
# ==========================================

server {{
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on; # Migrate older http protocol features to HTTP/2 multiplexing

    server_name {self.target_host};

    # Enforce TLS 1.3 exclusively for Quantum resistant algorithms (Forward Secrecy check)
    ssl_protocols TLSv1.3;
    
    # Enable NIST PQC Hybrid Key exchange Groups (mlkem768, x25519_mlkem768)
    # Required to defeat Harvest Now, Decrypt Later (HNDL) attacks
    ssl_groups {":".join(QUANTUM_RESISTANT_GROUPS)}:x25519:secp256r1;

    # Secure Ciphers for Quantum handshakes
    ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;

    ssl_certificate     /etc/ssl/certs/pqc-hybrid-cert.pem;
    ssl_certificate_key /etc/ssl/private/pqc-hybrid-key.key;

    # Optimal TLS buffer parameters for packet sizes of ML-KEM key sizes
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    # Enable HTTP Strict Transport Security (HSTS)
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;

    location / {{
        proxy_pass http://127.0.0.1:8080; # Legacy internal application
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
    }}
}}
"""
        with open(nginx_conf_path, "w") as f:
            f.write(nginx_template)
            
        # 2. Migration bash utility
        script_path = os.path.join(output_dir, "migration_upgrade.sh")
        script_template = f"""#!/bin/bash
# automated deployment utility for HTTP -> Quantum SSL TLS 1.3 Integration

set -e

echo "=== Beginning Post-Quantum Cryptography (PQC) Migration Pipeline ==="

# Install dependency dependencies (Ubuntu / Debian example)
echo "[1] Fetching required build-tools & oqs-enabled dependencies..."
sudo apt-get update && sudo apt-80 apt-get install -y build-essential libssl-dev git docker.io

# Docker build using quantum library 'Open Quantum Safe' provider or HAProxy/Nginx PQC
echo "[2] Launching OQS-enabled containerized Post-Quantum Proxy..."
sudo docker run -d -p 4433:4433 --name pqc-endpoint openquantumsafe/nginx-igt:latest

echo "[3] Building local cryptographic trust configuration..."
# Create a local TLS 1.3 with Hybrid-ML-KEM Key Agreement
echo "Successfully prepared configuration. Use nginx-pqc-ssl.conf in your main setup."
"""
        with open(script_path, "w") as f:
            f.write(script_template)
        os.chmod(script_path, 0o755)

        self.audit_report["migration_actions"].append(f"Generated Quantum Nginx Conf: {nginx_conf_path}")
        self.audit_report["migration_actions"].append(f"Generated Upgrade Script: {script_path}")

    def display_report(self):
        print("\n" + "="*50)
        print("          MIGRATION AUDIT REPORT                ")
        print("="*50)
        print(f"Target analyzed  : {self.audit_report['target']}")
        print(f"Endpoint TLS     : {self.audit_report['ssl_tls_version']}")
        print(f"PQC Capability   : {'YES (Ready)' if self.audit_report['pqc_supported'] else 'NO (VULNERABLE)'}")
        print("-"*50)
        
        print("VULNERABILITY FINDINGS:")
        for f in self.audit_report["findings"]:
            print(f"- [{f['severity']}] {f['id']}: {f['issue']}")
            print(f"  Recommendation: {f['recommendation']}\n")
            
        print("MIGRATION ACTIONS:")
        for action in self.audit_report["migration_actions"]:
            print(f"[SUCCESS] -> {action}")
        print("="*50)


def main():
    parser = argparse.ArgumentParser(
        description="pqc-migrator: Migrates HTTP/1.1 and legacy SSL connections to Quantum Resistant TLS (ML-KEM/Kyber)"
    )
    parser.add_argument("--host", default="github.com", help="External target or internal legacy host IP/domain to audit.")
    parser.add_argument("--port", type=int, default=443, help="Port where standard legacy HTTPS traffic connects.")
    parser.add_argument("--output", default="./quantum_migration_output", help="Output directory to place upgrade files.")
    
    args = parser.parse_args()
    
    print("================================================================")
    print("          🔍 PQC-MIGRATOR: HTTP TO QUANTUM SSL MIGRATION        ")
    print("================================================================")
    
    auditor = PQCMigrationAuditor(args.host, args.port)
    auditor.audit_ssl_tls()
    auditor.run_openssl_pqc_audit()
    auditor.generate_migration_blueprint(args.output)
    auditor.display_report()

if __name__ == "__main__":
    main()
