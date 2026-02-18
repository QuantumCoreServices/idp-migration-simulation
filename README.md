# Enterprise IdP Migration Simulation

## Keycloak + HashiCorp Vault → Okta + Okta Global Access (OGA)

A complete simulation demonstrating enterprise migration from self-hosted legacy identity infrastructure to modern cloud-native identity platform with zero-trust network access.

---

## Executive Summary

This project provides a hands-on simulation of migrating from:
- **Keycloak** (self-hosted IdP) → **Okta Workforce Identity**
- **HashiCorp Vault** (secrets management) → **Okta Advanced Server Access (ASA)** + Cloud Secrets Managers
- **VPN/Perimeter Security** → **Okta Global Access (OGA/ZTNA)**

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                         MIGRATION ARCHITECTURE                                   │
└─────────────────────────────────────────────────────────────────────────────────┘

     LEGACY STATE                    HYBRID STATE                    TARGET STATE
  ┌───────────────────┐          ┌───────────────────┐          ┌───────────────────┐
  │                   │          │                   │          │                   │
  │ ┌─────────────┐  │          │ ┌─────────────┐  │          │ ┌─────────────┐  │
  │ │  KEYCLOAK   │  │          │ │  KEYCLOAK   │──┼──────────┼─│    OKTA     │  │
  │ │  (Primary)  │  │   ───►   │ │  (Legacy)   │  │   ───►   │ │  (Primary)  │  │
  │ └─────────────┘  │          │ └──────┬──────┘  │          │ └─────────────┘  │
  │                   │          │        │ SAML    │          │        │         │
  │ ┌─────────────┐  │          │        ▼ Bridge  │          │        ▼         │
  │ │    VAULT    │  │          │ ┌─────────────┐  │          │ ┌─────────────┐  │
  │ │  (Secrets)  │  │          │ │    OKTA     │  │          │ │    OGA      │  │
  │ └─────────────┘  │          │ │  (Shadow)   │  │          │ │  (ZTNA)     │  │
  │                   │          │ └─────────────┘  │          │ └─────────────┘  │
  │ ┌─────────────┐  │          │                   │          │                   │
  │ │     VPN     │  │          │ ┌─────────────┐  │          │ ┌─────────────┐  │
  │ │ (Perimeter) │  │          │ │    OGA      │  │          │ │  Cloud SM   │  │
  │ └─────────────┘  │          │ │  (Testing)  │  │          │ │  (Secrets)  │  │
  │                   │          │ └─────────────┘  │          │ └─────────────┘  │
  └───────────────────┘          └───────────────────┘          └───────────────────┘

  Phase 1-2                       Phase 3-4                       Phase 5-6
  Assessment                      Parallel Run                    Full Cutover
```

---

## Why This Migration?

### Legacy Challenges

| Challenge | Keycloak/Vault Impact |
|-----------|----------------------|
| **Infrastructure Overhead** | Patching, scaling, HA configuration, disaster recovery |
| **Limited Threat Detection** | No behavioral analytics, no impossible travel detection |
| **Manual Processes** | User provisioning, MFA enrollment, access reviews |
| **No Device Posture** | Cannot verify device health before granting access |
| **Compliance Burden** | Manual audit reports, limited logging capabilities |
| **On-Call Fatigue** | Identity team responsible for 24/7 availability |

### Modern Benefits (Okta + OGA)

| Benefit | Okta/OGA Capability |
|---------|---------------------|
| **99.99% SLA** | Cloud-native, globally distributed |
| **Adaptive Security** | Risk-based authentication, threat detection |
| **Automation** | Lifecycle management, workflows, SCIM |
| **Zero Trust** | Device trust, network zones, continuous verification |
| **Compliance** | Built-in reports, SOC2/HIPAA/FedRAMP |
| **Reduced TCO** | No infrastructure, reduced staffing |

---

## Migration Phases

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                           MIGRATION TIMELINE                                     │
├─────────────────────────────────────────────────────────────────────────────────┤
│                                                                                  │
│  Week   1    2    3    4    5    6    7    8    9   10   11   12   13   14     │
│         │    │    │    │    │    │    │    │    │    │    │    │    │    │      │
│ PHASE 1 ├────┴────┤                                                             │
│ Assess  █████████│                                                              │
│                   │                                                             │
│ PHASE 2           ├────┴────┴────┤                                              │
│ Parallel          ███████████████│                                              │
│                                   │                                              │
│ PHASE 3                           ├────┴────┴────┴────┤                         │
│ Cutover                           █████████████████████│                        │
│                                                         │                        │
│ PHASE 4                                ├────┴────┴────┤│                        │
│ Secrets                                ████████████████│                        │
│                                                         │                        │
│ PHASE 5                                      ├────┴────┴────┴────┤              │
│ OGA/ZTNA                                     ████████████████████│              │
│                                                                   │              │
│ PHASE 6                                                           ├────┤        │
│ Decom                                                             █████│        │
│                                                                                  │
└─────────────────────────────────────────────────────────────────────────────────┘
```

### Phase Details

| Phase | Duration | Key Activities |
|-------|----------|----------------|
| **1: Assessment** | 2 weeks | Export Keycloak config, inventory Vault secrets, map app dependencies |
| **2: Parallel** | 3 weeks | Deploy Okta, configure SAML bridge, sync users, test auth flows |
| **3: Cutover** | 4 weeks | Migrate apps in 3 waves (low/medium/critical risk) |
| **4: Secrets** | 3 weeks | Migrate Vault secrets to Okta ASA + cloud secret managers |
| **5: OGA** | 4 weeks | Implement zero-trust, device trust, retire VPN |
| **6: Decommission** | 2 weeks | Retire Keycloak/Vault, archive configs, final validation |

---

## Project Structure

```
idp-migration-simulation/
│
├── README.md                           # This file
├── .gitignore
│
├── docker/                             # Local simulation environment
│   ├── docker-compose.yml              # Full stack (Keycloak + Vault + Apps)
│   ├── keycloak/
│   │   └── realm-export.json           # Pre-configured realm
│   └── vault/
│       └── config.hcl                  # Vault configuration
│
├── phase1-assessment/                  # Discovery & inventory
│   ├── keycloak-audit.py               # Export and analyze Keycloak
│   ├── vault-inventory.py              # Inventory all secrets
│   ├── app-dependency-map.yaml         # Application dependencies
│   └── migration-readiness.md          # Assessment report template
│
├── phase2-parallel/                    # Side-by-side deployment
│   ├── okta-terraform/                 # Okta Infrastructure as Code
│   │   ├── main.tf
│   │   ├── variables.tf
│   │   ├── groups.tf
│   │   ├── apps.tf
│   │   └── policies.tf
│   ├── keycloak-bridge/                # SAML bridge for gradual cutover
│   │   ├── saml-idp-config.xml
│   │   └── attribute-mapping.json
│   └── user-sync/
│       └── sync-users.py               # Keycloak → Okta user sync
│
├── phase3-cutover/                     # Application migration
│   ├── wave1-low-risk/                 # Dev tools, docs
│   │   ├── apps.yaml
│   │   └── cutover-checklist.md
│   ├── wave2-medium-risk/              # Business apps
│   │   ├── apps.yaml
│   │   └── cutover-checklist.md
│   ├── wave3-critical/                 # Production, customer-facing
│   │   ├── apps.yaml
│   │   └── cutover-checklist.md
│   ├── rollback-procedures.md
│   └── runbook.md                      # Step-by-step cutover guide
│
├── phase4-secrets/                     # Secrets migration
│   ├── vault-export.py                 # Export Vault secrets (sanitized)
│   ├── okta-asa-setup.py               # Configure Okta ASA
│   ├── aws-secrets-migration.py        # Migrate to AWS Secrets Manager
│   ├── azure-keyvault-migration.py     # Migrate to Azure Key Vault
│   └── pki-rotation-plan.md            # Certificate migration
│
├── phase5-oga/                         # Zero-trust implementation
│   ├── oga-terraform/                  # OGA Infrastructure as Code
│   │   ├── main.tf
│   │   ├── access-policies.tf
│   │   ├── device-trust.tf
│   │   └── network-zones.tf
│   ├── device-enrollment.md            # Device trust setup
│   ├── vpn-sunset-plan.md              # VPN decommission plan
│   └── ztna-architecture.md            # Zero-trust design doc
│
├── monitoring/                         # Observability
│   ├── dashboards/
│   │   ├── migration-progress.json     # Grafana dashboard
│   │   └── auth-comparison.json        # Legacy vs modern metrics
│   ├── alerts.yaml                     # Alert definitions
│   └── slo-definitions.yaml            # SLOs for migration
│
└── scripts/                            # Automation & utilities
    ├── keycloak/
    │   ├── export-realm.sh
    │   ├── list-users.py
    │   └── backup-config.sh
    ├── okta/
    │   ├── create-app.py
    │   ├── sync-groups.py
    │   └── verify-auth.py
    ├── vault/
    │   ├── list-secrets.sh
    │   ├── export-policies.py
    │   └── rotate-credentials.sh
    └── oga/
        ├── deploy-gateway.sh
        ├── test-device-trust.py
        └── verify-ztna.sh
```

---

## Quick Start

### Prerequisites

- Docker & Docker Compose
- Python 3.9+
- Terraform 1.0+
- Okta Developer Account (free)

### 1. Start Legacy Stack

```bash
# Clone the repository
git clone https://github.com/QuantumCoreServices/idp-migration-simulation.git
cd idp-migration-simulation

# Start Keycloak + Vault + Sample Apps
cd docker
docker-compose up -d

# Access points:
# Keycloak: http://localhost:8080 (admin/admin)
# Vault: http://localhost:8200 (token: dev-root-token)
# Sample App: http://localhost:3000
```

### 2. Run Phase 1 Assessment

```bash
cd phase1-assessment

# Export Keycloak configuration
python keycloak-audit.py --realm production --output keycloak-export.json

# Inventory Vault secrets
python vault-inventory.py --output vault-inventory.json

# Generate migration readiness report
python generate-report.py
```

### 3. Deploy Okta (Phase 2)

```bash
cd phase2-parallel/okta-terraform

# Configure Okta credentials
export OKTA_ORG_NAME="your-org"
export OKTA_BASE_URL="okta.com"
export OKTA_API_TOKEN="your-token"

# Deploy Okta configuration
terraform init
terraform plan
terraform apply
```

### 4. Run Parallel Authentication Test

```bash
cd scripts/okta
python verify-auth.py --compare-keycloak
```

### 5. Execute Cutover (Phase 3)

```bash
cd phase3-cutover

# Wave 1: Low-risk applications
./cutover-wave.sh wave1-low-risk

# Validate and proceed
./validate-wave.sh wave1-low-risk

# Continue with waves 2 and 3...
```

---

## Key Demonstrations

### 1. SAML Bridge (Gradual Cutover)

Shows how to maintain authentication continuity during migration:

```
User Login Request
        │
        ▼
┌───────────────────┐
│   OKTA (Primary)  │
│                   │
│  User in Okta?    │
│    YES ─────────► Authenticate with Okta
│    NO             │
│     │             │
│     ▼             │
│  SAML Bridge      │
│     │             │
│     ▼             │
│  ┌───────────┐   │
│  │ KEYCLOAK  │   │
│  │ (Legacy)  │   │
│  └───────────┘   │
│     │             │
│     ▼             │
│  Return to Okta   │
│  (JIT Provision)  │
└───────────────────┘
```

### 2. Secrets Migration Strategy

```
┌─────────────────────────────────────────────────────────────────┐
│                  SECRETS MIGRATION STRATEGY                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  VAULT                           TARGET                          │
│  ┌────────────────────┐         ┌────────────────────┐          │
│  │ KV Secrets         │   ───►  │ AWS Secrets Mgr    │          │
│  │ (API keys, creds)  │         │ Azure Key Vault    │          │
│  └────────────────────┘         │ GCP Secret Mgr     │          │
│                                  └────────────────────┘          │
│  ┌────────────────────┐         ┌────────────────────┐          │
│  │ Dynamic Secrets    │   ───►  │ Cloud IAM Roles    │          │
│  │ (AWS, Database)    │         │ Workload Identity  │          │
│  └────────────────────┘         └────────────────────┘          │
│                                                                  │
│  ┌────────────────────┐         ┌────────────────────┐          │
│  │ SSH Certificates   │   ───►  │ Okta ASA           │          │
│  │ (Server Access)    │         │ (Advanced Server)  │          │
│  └────────────────────┘         └────────────────────┘          │
│                                                                  │
│  ┌────────────────────┐         ┌────────────────────┐          │
│  │ PKI Certificates   │   ───►  │ Cloud Certificate  │          │
│  │ (TLS, mTLS)        │         │ Manager + OGA      │          │
│  └────────────────────┘         └────────────────────┘          │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### 3. OGA Zero-Trust Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    OGA ZERO-TRUST ACCESS                         │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│      ┌──────────┐                                               │
│      │   User   │                                               │
│      │ + Device │                                               │
│      └────┬─────┘                                               │
│           │                                                      │
│           ▼                                                      │
│  ┌─────────────────────────────────────┐                        │
│  │         OKTA GLOBAL ACCESS          │                        │
│  │                                      │                        │
│  │  1. Identity Verification           │                        │
│  │     └─► Okta Authentication         │                        │
│  │     └─► MFA Challenge               │                        │
│  │                                      │                        │
│  │  2. Device Trust                    │                        │
│  │     └─► OS Version Check            │                        │
│  │     └─► Encryption Status           │                        │
│  │     └─► Endpoint Protection         │                        │
│  │     └─► Certificate Validation      │                        │
│  │                                      │                        │
│  │  3. Context Evaluation              │                        │
│  │     └─► Network Zone                │                        │
│  │     └─► Time of Access              │                        │
│  │     └─► Risk Score                  │                        │
│  │     └─► Behavior Analytics          │                        │
│  │                                      │                        │
│  │  4. Policy Decision                 │                        │
│  │     └─► Grant / Deny / Step-up      │                        │
│  │                                      │                        │
│  └─────────────────┬────────────────────┘                        │
│                    │                                             │
│                    ▼                                             │
│  ┌─────────────────────────────────────┐                        │
│  │        APPLICATION GATEWAY          │                        │
│  │                                      │                        │
│  │  • No VPN Required                  │                        │
│  │  • Application-level Access         │                        │
│  │  • Continuous Verification          │                        │
│  │  • Session Recording (optional)     │                        │
│  │                                      │                        │
│  └─────────────────┬────────────────────┘                        │
│                    │                                             │
│       ┌────────────┼────────────┐                               │
│       ▼            ▼            ▼                               │
│   ┌───────┐   ┌───────┐   ┌───────┐                            │
│   │  AWS  │   │ Azure │   │On-Prem│                            │
│   │ Apps  │   │ Apps  │   │ Apps  │                            │
│   └───────┘   └───────┘   └───────┘                            │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

---

## Success Criteria

| Metric | Baseline (Legacy) | Target (Modern) | Actual |
|--------|------------------|-----------------|--------|
| Authentication Latency | 450ms | <200ms | TBD |
| MFA Adoption | 65% | 100% | TBD |
| SSO Success Rate | 98.5% | 99.9% | TBD |
| Mean Time to Provision | 4 hours | 5 minutes | TBD |
| Device Compliance | 0% | 100% | TBD |
| Security Incidents | ~12/quarter | <3/quarter | TBD |
| Infrastructure Costs | $15K/month | $8K/month | TBD |
| On-Call Incidents | ~20/month | <5/month | TBD |

---

## Risk Mitigation

### Rollback Procedures

Each phase includes tested rollback procedures:

```bash
# Phase 2 Rollback: Disable SAML bridge, revert to Keycloak-only
./scripts/rollback/phase2-rollback.sh

# Phase 3 Rollback: Repoint application to Keycloak
./scripts/rollback/app-rollback.sh --app <app-name>

# Emergency Rollback: Full revert to legacy stack
./scripts/rollback/emergency-rollback.sh
```

### Communication Plan

- **Week -2**: Announce migration to all users
- **Each Wave**: 48-hour advance notice to affected teams
- **Day-of**: Real-time status updates via Slack/Teams
- **Post-Cutover**: Feedback collection and support hotline

---

## Technologies Demonstrated

| Category | Technologies |
|----------|-------------|
| **Legacy IdP** | Keycloak 22.x, LDAP Federation |
| **Secrets Management** | HashiCorp Vault, PKI |
| **Modern IdP** | Okta Workforce Identity Cloud |
| **Zero Trust** | Okta Global Access (OGA), ZTNA |
| **Infrastructure** | Terraform, Docker, Python |
| **Monitoring** | Grafana, Prometheus, Splunk |
| **Cloud Platforms** | AWS, Azure, GCP |

---

## Author

**Sheniah Ferguson**
IAM Security Engineer

---

## License

MIT License - See LICENSE file for details.
