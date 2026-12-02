# Live-Exposed Azure Honeypot

**Microsoft Azure | Microsoft Sentinel | Defender for Endpoint | KQL | MySQL**

## Project Overview

This project demonstrates the deployment, monitoring, investigation, and recovery of a publicly exposed honeypot hosted in Microsoft Azure.

The objective was to capture real-world attacker activity, analyze authentication and endpoint telemetry, investigate security incidents, and apply incident response procedures.

The environment was intentionally vulnerable.

## Key Accomplishments

- Deployed a Windows 11 honeypot in Microsoft Azure.
- Configured MySQL log ingestion into Azure Log Analytics.
- Integrated Microsoft Defender for Endpoint and Microsoft Sentinel.
- Created detection rules to monitor suspicious activity.
- Investigated unauthorized Windows and MySQL access.
- Correlated authentication, process, network, and database telemetry using KQL.
- Isolated the compromised endpoint and collected forensic investigation packages.
- Hardened the environment and restored the affected database.

## Key Findings

| Security Event | Observed Result |
|---|---|
| Windows Authentication | Successful unauthorized administrator login |
| Endpoint Activity | Interactive process execution following remote access |
| Network Activity | External connection associated with the remote session |
| MySQL Authentication | Unauthorized remote root access |
| Database Compromise | Unauthorized database modification and creation of a ransom message |
| Incident Containment | Endpoint isolated using Microsoft Defender |
| Database Recovery | Restored from a known-good dataset or backup |

## Project Implementation

| Phase | Description |
|---|---|
| [Phase 0](Phase%2000%20%E2%80%94%20Honeypot%20Architecture.md) | Honeypot Architecture |
| [Phase 1](Phase%2001%20%E2%80%94%20Build%20the%20VM%20Honeypot.md) | Azure VM Deployment |
| [Phase 2](Phase%2002%20%E2%80%94%20Install%20%26%20populate%20MySQL.md) | MySQL Configuration |
| [Phase 3](Phase%2003%20%E2%80%94%20Feed%20MySQL%20Logs%20into%20Log%20Analytics.md) | Log Collection and Ingestion |
| [Phase 4](Phase%2004%20%E2%80%94%20Create%20Detection%20Rules.md) | Detection Engineering |
| [Phase 5](Phase%2005%20%E2%80%94%20Weaken%20%26%20Expose%20the%20Honeypot.md) | Controlled Honeypot Exposure |
| [Phase 6](Phase%2006%20%E2%80%94%20Detect%20the%20Breach.md) | Threat Detection |
| [Phase 7](Phase%2007%20%E2%80%94%20Analyze%20the%20Breach.md) | Security Investigation |
| [Phase 8](Phase%2008%20%E2%80%94%20Contain%20the%20Breach.md) | Incident Containment |
| [Phase 9](Phase%2009%20%E2%80%94%20Eradication%20and%20Recovery.md) | Eradication and Recovery |
| [Phase 10](Phase%2010%20%E2%80%94%20Reporting.md) | Incident Reporting |

## Technical Skills Demonstrated

- Azure cloud infrastructure and network security
- SIEM and EDR integration
- Log ingestion and telemetry analysis
- KQL-based threat hunting
- Incident investigation and evidence collection
- Endpoint isolation and security hardening
- Database recovery
