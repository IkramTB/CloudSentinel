# CloudSentinel

### Unified Cybersecurity and Cloud Security Monitoring Platform

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi)
![React](https://img.shields.io/badge/React-Frontend-61DAFB?logo=react)
![TypeScript](https://img.shields.io/badge/TypeScript-Frontend-3178C6?logo=typescript)
![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-005571)
![Docker](https://img.shields.io/badge/Docker-Infrastructure-2496ED?logo=docker)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite)
![Status](https://img.shields.io/badge/Status-Academic_Project-success)

## Overview

CloudSentinel is a cybersecurity platform designed to centralize
security monitoring, threat detection, cloud security posture
management, incident investigation and security orchestration.

The platform combines multiple cybersecurity capabilities within
a unified interface inspired by Security Operations Centers (SOC).

Developed as an engineering academic project at EMSI Rabat,
CloudSentinel demonstrates the integration of security monitoring,
cloud auditing, automated detection and incident response.

## Problem Statement

Modern information systems generate large volumes of security
events across endpoints, networks, applications and cloud services.

Managing these events through separate security tools increases
operational complexity and makes threat investigation more difficult.

CloudSentinel addresses this challenge by centralizing security
information, correlating events, identifying misconfigurations
and supporting incident response workflows.

## Key Features

| Module | Description |
|--------|-------------|
| SIEM | Security event collection, normalization and correlation |
| SOC | Centralized monitoring and incident investigation |
| CSPM | Cloud security posture assessment for IAM, S3 and EC2 |
| SOAR | Security orchestration and controlled response playbooks |
| Threat Intelligence | IOC management and detection enrichment |
| Machine Learning | Behavioral analysis and anomaly detection |
| MITRE ATT&CK | Mapping detections to adversarial techniques |
| CloudTrail | Cloud authentication and activity monitoring |
| Kubernetes | Kubernetes audit event collection |
| PostgreSQL | Database security event monitoring |
| RBAC | Role-based access control and session management |
| Audit Logging | Traceability of security operations |

## System Architecture

```mermaid
flowchart TD
    A[Windows Endpoints] --> B[Wazuh Manager]
    B --> C[Wazuh Indexer]
    C --> D[FastAPI Backend]

    E[AWS-Compatible Cloud Lab] --> D
    F[CloudTrail Events] --> D
    G[Kubernetes Audit Events] --> D
    H[PostgreSQL Events] --> D

    D --> I[Detection and Correlation Engine]
    D --> J[CSPM Engine]
    D --> K[Threat Intelligence]
    D --> L[Behavioral Analysis]

    I --> M[Incident Management]
    J --> M
    K --> M
    L --> M

    M --> N[SOAR Playbooks]
    D <--> O[(SQLite Database)]
    D <--> P[React SOC Dashboard]
```

## Security Capabilities

### SIEM and Detection Engine

- Security event ingestion from Wazuh.
- Event normalization and correlation.
- Rule-based threat detection.
- Incident generation and investigation.
- MITRE ATT&CK technique mapping.

### Cloud Security Posture Management

- Cloud asset inventory.
- IAM security assessment.
- S3 bucket configuration auditing.
- EC2 security group assessment.
- Security findings and compliance indicators.
- Historical posture tracking.

### Security Orchestration and Response

- Authentication failure investigation.
- S3 laboratory remediation.
- Indicator of compromise review.
- Approval-based response workflows.
- Controlled simulations and action traceability.

### Threat Intelligence

- Indicator of compromise extraction.
- IOC storage and classification.
- Detection enrichment.
- Association between security events and indicators.

### Machine Learning

- Behavioral analysis.
- Anomaly detection.
- Security event evaluation.
- Laboratory calibration and validation.

## Technology Stack

| Layer | Technologies |
|-------|--------------|
| Backend | Python, FastAPI, Uvicorn |
| Frontend | React, TypeScript |
| Database | SQLite |
| Security Monitoring | Wazuh |
| Infrastructure | Docker, WSL2, Ubuntu |
| Cloud Laboratory | AWS-compatible simulation, Moto, Boto3 |
| API Documentation | Swagger / OpenAPI |
| Security Framework | MITRE ATT&CK |
| Testing | Pytest, Vitest, Playwright |
| Version Control | Git and GitHub |

## Project Structure

```text
CloudSentinel/
├── backend/
│   ├── app/
│   ├── tests/
│   ├── requirements.txt
│   ├── start-local.sh
│   └── start_local.py
├── dashboard/
│   ├── src/
│   ├── tests/
│   └── package.json
├── detection_engine/
│   └── rules/
├── infrastructure/
├── labs/
├── docs/
├── CloudSentinel_UML_valides/
├── reports/
├── .gitignore
└── README.md
```

## UML Design

The project includes UML diagrams describing its functional
and technical design.

### Use Case Diagram

![Use Case Diagram](CloudSentinel_UML_valides/CloudSentinel_UML_valides/uml_01_cas_utilisation.png)

### Class Diagram

![Class Diagram](CloudSentinel_UML_valides/CloudSentinel_UML_valides/uml_02_classes.png)

### Activity Diagram

![Activity Diagram](CloudSentinel_UML_valides/CloudSentinel_UML_valides/uml_03_activite_globale.png)

### Sequence Diagrams

[View sequence diagrams](CloudSentinel_UML_valides/CloudSentinel_UML_valides/uml_04_diagrammes_sequences.pdf)

## Getting Started

### Prerequisites

- Python 3.12
- Node.js and npm
- Git
- Docker
- Ubuntu or WSL2
- A configured Wazuh environment for live security monitoring

### Clone the Repository

```bash
git clone https://github.com/IkramTB/CloudSentinel.git
cd CloudSentinel
```

### Install Backend Dependencies

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Configure the local environment using the provided
`.env.example` template.

### Install Frontend Dependencies

```bash
cd dashboard
npm install
```

Run this step from the repository root.

For complete configuration and startup instructions,
consult the installation and startup documentation.

## Documentation

- [Installation Guide](docs/GUIDE_INSTALLATION_CLOUDSENTINEL.md)
- [Global Startup Guide](docs/GUIDE_DEMARRAGE_GLOBAL.md)
- [Demonstration Guide](docs/GUIDE_DEMONSTRATION_PFA.md)
- [Technical Validation Report](docs/RAPPORT_VALIDATION_TECHNIQUE.md)
- [Final Security Assessment](docs/BILAN_SECURITE_FINAL.md)
- [MITRE ATT&CK Mapping](docs/MATRICE_MITRE_CLOUD.md)
- [Final Acceptance Testing](docs/RECETTE_FINALE_CLOUDSENTINEL.md)

## Testing and Validation

The project includes automated and laboratory-based validation
covering:

- Backend API testing.
- Frontend component testing.
- Authentication and authorization.
- Detection and correlation rules.
- Cloud security posture assessment.
- Incident management.
- SOAR workflows.
- Threat Intelligence integration.
- Kubernetes and PostgreSQL event collection.
- Behavioral analysis.

The validation documentation describes the tested scenarios
and their results.

## Security Considerations

CloudSentinel is intended for authorized security monitoring,
academic research and controlled laboratory environments.

Cloud remediation and attack simulation scenarios must only
be performed on systems for which explicit authorization exists.

Production credentials, private keys, authentication tokens
and sensitive security data must not be committed to Git.

## Limitations and Future Improvements

- Large-scale production deployment and performance evaluation.
- Extended cloud provider coverage.
- Additional detection and correlation rules.
- Continuous integration and deployment.
- Expanded machine learning evaluation.
- Advanced distributed storage and scalability.

## Authors

**Ikram Tbaik**

Engineering Student — Cybersecurity and Network Infrastructure

- GitHub: https://github.com/IkramTB
- LinkedIn: https://www.linkedin.com/in/tbaik-ikram-79146a312/

**Ilyass Bouatia**

Engineering Student — Project Contributor

## Academic Context

- Institution: EMSI Rabat
- Program: Computer and Network Engineering
- Specialization: Cybersecurity and Network Infrastructure
- Project: PFA — Projet de Fin d'Année
- Academic Year: 2026–2027

---

**CloudSentinel — Centralize. Detect. Investigate. Respond.**
