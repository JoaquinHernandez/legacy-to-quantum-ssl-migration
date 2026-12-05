# legacy-to-quantum-ssl-migration

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/1b40d03f-2bc0-42c9-9e78-d65f2db54947" />

legacy-to-quantum-ssl-migratio

# legacy-to-quantum-ssl-migration 🔒🚀

> A lightweight, self-hosted cryptographic auditor, inventory discovery (CBOM) tool, and hybrid Post-Quantum Cryptography (PQC) configuration pipeline to transition legacy HTTP/1.1 and HTTP/2 endpoints to quantum-resistant TLS 1.3.

This repository helps organizations map and mitigate **"Harvest Now, Decrypt Later" (HNDL)** vulnerabilities by analyzing local and remote servers, detecting legacy configurations (such as TLS 1.2 or old algorithms), and outputting production-grade post-quantum blueprints (such as NGINX configuration templates with NIST-approved `ML-KEM-768`).

---

## 🏗️ Architecture

                  [ LEGACY ENDPOINT ] 
                     (HTTP/1.1 or 2)
                           │
                           ▼
               [ pqc_migration_auditor.py ] 
                           │
             ┌─────────────┴─────────────┐
             ▼                           ▼
    [ CBOM AUDIT REPORT ]     [ QUANTUM BLUEPRINTS ]
    • Check TLS Protocols     • NGINX PQC Enforcer
    • Verify Cipher Suites    • HAProxy Hybrid Enforcer
    • Detect Missing PQC      • OQS Migration Playbook
                                         │
                                         ▼
                               [ QUANTUM-SECURED TLS ]
                              (Hybrid TLS 1.3 / ML-KEM)

---

## ✨ Features

- **Inventory Discovery (CBOM):** Audits and scans ports/hosts to map legacy TLS 1.0, 1.1, and 1.2 usage as well as HTTP/1.1 and HTTP/2 ALPN.
- **Deep Handshake Checks:** Looks for support of modern post-quantum algorithms (like `ML-KEM`, `Kyber`) and evaluates if hybrid key exchange (e.g., `X25519MLKEM768`) is used.
- **Blueprints Output:** Generates ready-to-use production server configurations for NGINX & HAProxy enforcement using NIST-compliant curves.
- **Docker/OQS Sandboxing:** Builds automation routines using "Open Quantum Safe" (OQS) libraries to establish sandbox-grade local test environments.

---

## 🛠️ Quick Start

```bash
# Clone the repository
git clone [https://github.com/JoaquinHernandez/legacy-to-quantum-ssl-migration.git](https://github.com/JoaquinHernandez/legacy-to-quantum-ssl-migration.git)
cd legacy-to-quantum-ssl-migration

# Run the Audit & Generate blueprints for your host
python3 pqc_migration_auditor.py --host github.com --port 443 --output ./pqc_blueprints
