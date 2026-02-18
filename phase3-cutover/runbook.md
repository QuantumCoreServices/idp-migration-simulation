# Application Cutover Runbook

## Keycloak → Okta Application Migration

---

## Overview

This runbook provides step-by-step procedures for migrating applications from Keycloak to Okta. Each application cutover follows a standardized process with validation checkpoints.

---

## Pre-Cutover Checklist

Before starting any application cutover:

- [ ] Application owner identified and available
- [ ] Okta application configured and tested in staging
- [ ] User access verified in Okta
- [ ] Rollback procedure documented
- [ ] Maintenance window scheduled
- [ ] Communication sent to affected users
- [ ] Monitoring dashboards ready
- [ ] Support team briefed

---

## Cutover Process

### Phase 1: Pre-Cutover (T-24 hours)

```
┌─────────────────────────────────────────────────────────────────┐
│                    PRE-CUTOVER ACTIVITIES                        │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  T-24h  □ Verify Okta app configuration                         │
│         □ Test authentication flow in staging                   │
│         □ Confirm user/group assignments                        │
│         □ Document current Keycloak configuration               │
│                                                                  │
│  T-12h  □ Send user notification email                          │
│         □ Update status page                                    │
│         □ Confirm support team availability                     │
│                                                                  │
│  T-2h   □ Final staging test                                    │
│         □ Prepare rollback scripts                              │
│         □ Join change management bridge call                    │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Phase 2: Cutover Execution

#### Step 1: Disable Keycloak Client (5 minutes)

```bash
#!/bin/bash
# disable-keycloak-client.sh

KEYCLOAK_URL="${KEYCLOAK_URL:-http://localhost:8080}"
REALM="${KEYCLOAK_REALM:-production}"
CLIENT_ID="$1"

# Get admin token
TOKEN=$(curl -s -X POST "${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token" \
  -d "client_id=admin-cli" \
  -d "username=${KEYCLOAK_ADMIN}" \
  -d "password=${KEYCLOAK_ADMIN_PASSWORD}" \
  -d "grant_type=password" | jq -r '.access_token')

# Get client UUID
CLIENT_UUID=$(curl -s -H "Authorization: Bearer ${TOKEN}" \
  "${KEYCLOAK_URL}/admin/realms/${REALM}/clients?clientId=${CLIENT_ID}" | jq -r '.[0].id')

# Disable client
curl -s -X PUT -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  "${KEYCLOAK_URL}/admin/realms/${REALM}/clients/${CLIENT_UUID}" \
  -d '{"enabled": false}'

echo "Client ${CLIENT_ID} disabled in Keycloak"
```

#### Step 2: Update Application Configuration (10-30 minutes)

**For OIDC Applications:**

```yaml
# Before (Keycloak)
oidc:
  issuer: https://keycloak.example.com/realms/production
  client_id: my-app
  client_secret: ${KEYCLOAK_CLIENT_SECRET}
  scopes: openid profile email

# After (Okta)
oidc:
  issuer: https://your-org.okta.com
  client_id: ${OKTA_CLIENT_ID}
  client_secret: ${OKTA_CLIENT_SECRET}
  scopes: openid profile email groups
```

**For SAML Applications:**

```xml
<!-- Update IdP Metadata URL -->
<!-- Before: Keycloak -->
<md:EntityDescriptor entityID="https://keycloak.example.com/realms/production">

<!-- After: Okta -->
<md:EntityDescriptor entityID="http://www.okta.com/your-app-id">
```

#### Step 3: Deploy Configuration Change

```bash
#!/bin/bash
# deploy-cutover.sh

APP_NAME="$1"
ENVIRONMENT="$2"

echo "=== Deploying ${APP_NAME} cutover to ${ENVIRONMENT} ==="

# Option A: Kubernetes deployment
kubectl set env deployment/${APP_NAME} \
  OIDC_ISSUER="https://your-org.okta.com" \
  OIDC_CLIENT_ID="${OKTA_CLIENT_ID}" \
  -n ${ENVIRONMENT}

# Wait for rollout
kubectl rollout status deployment/${APP_NAME} -n ${ENVIRONMENT}

# Option B: Environment variable update (for VM/container)
# ssh app-server "sudo systemctl restart ${APP_NAME}"

echo "=== Deployment complete ==="
```

#### Step 4: Validate Authentication (15 minutes)

```bash
#!/bin/bash
# validate-cutover.sh

APP_URL="$1"

echo "=== Validating Cutover ==="

# Test 1: Check OIDC discovery endpoint
echo "Checking OIDC discovery..."
DISCOVERY=$(curl -s "${APP_URL}/.well-known/openid-configuration" | jq -r '.issuer')
if [[ "${DISCOVERY}" == *"okta.com"* ]]; then
  echo "✓ OIDC issuer is Okta"
else
  echo "✗ OIDC issuer is NOT Okta: ${DISCOVERY}"
  exit 1
fi

# Test 2: Automated login test (using service account)
echo "Testing authentication flow..."
TOKEN=$(curl -s -X POST "https://your-org.okta.com/oauth2/v1/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials" \
  -d "client_id=${OKTA_CLIENT_ID}" \
  -d "client_secret=${OKTA_CLIENT_SECRET}" \
  -d "scope=api" | jq -r '.access_token')

if [[ "${TOKEN}" != "null" && -n "${TOKEN}" ]]; then
  echo "✓ OAuth token obtained successfully"
else
  echo "✗ Failed to obtain OAuth token"
  exit 1
fi

# Test 3: API call with token
echo "Testing API access..."
RESPONSE=$(curl -s -w "%{http_code}" -o /dev/null \
  -H "Authorization: Bearer ${TOKEN}" \
  "${APP_URL}/api/health")

if [[ "${RESPONSE}" == "200" ]]; then
  echo "✓ API access successful"
else
  echo "✗ API access failed: HTTP ${RESPONSE}"
  exit 1
fi

echo "=== All validations passed ==="
```

### Phase 3: Post-Cutover

#### Monitoring (First 2 hours)

```
┌─────────────────────────────────────────────────────────────────┐
│                    POST-CUTOVER MONITORING                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  METRIC                    BASELINE    THRESHOLD    STATUS      │
│  ─────────────────────────────────────────────────────────────  │
│  Auth Success Rate         99.5%       > 99%        □ Pass      │
│  Auth Latency (p95)        200ms       < 500ms      □ Pass      │
│  Error Rate                0.5%        < 2%         □ Pass      │
│  Active Sessions           1000        > 500        □ Pass      │
│  Support Tickets           0           < 10         □ Pass      │
│                                                                  │
│  ESCALATION:                                                    │
│  - If any metric fails, execute rollback                        │
│  - Page on-call if > 5 support tickets in 30 min                │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

#### User Validation

```python
#!/usr/bin/env python3
"""
Post-cutover user validation script
Tests a sample of users to verify successful migration
"""

import requests
from typing import List, Dict

OKTA_ORG = "your-org.okta.com"
OKTA_TOKEN = "your-api-token"

def get_recent_logins(app_id: str, hours: int = 2) -> List[Dict]:
    """Get recent successful logins to the application."""
    url = f"https://{OKTA_ORG}/api/v1/logs"
    params = {
        "filter": f'eventType eq "user.authentication.sso" and target.id eq "{app_id}"',
        "since": f"{hours}h",
        "limit": 100
    }
    headers = {"Authorization": f"SSWS {OKTA_TOKEN}"}

    response = requests.get(url, headers=headers, params=params)
    return response.json()

def validate_users(app_id: str) -> Dict:
    """Validate user logins post-cutover."""
    logins = get_recent_logins(app_id)

    unique_users = set()
    successful = 0
    failed = 0

    for event in logins:
        user = event.get("actor", {}).get("alternateId")
        unique_users.add(user)

        if event.get("outcome", {}).get("result") == "SUCCESS":
            successful += 1
        else:
            failed += 1

    return {
        "unique_users": len(unique_users),
        "successful_logins": successful,
        "failed_logins": failed,
        "success_rate": successful / (successful + failed) * 100 if (successful + failed) > 0 else 0
    }

if __name__ == "__main__":
    import sys
    app_id = sys.argv[1]
    results = validate_users(app_id)

    print(f"Post-Cutover Validation Results:")
    print(f"  Unique Users: {results['unique_users']}")
    print(f"  Successful Logins: {results['successful_logins']}")
    print(f"  Failed Logins: {results['failed_logins']}")
    print(f"  Success Rate: {results['success_rate']:.2f}%")
```

---

## Rollback Procedure

If issues are detected during or after cutover:

### Immediate Rollback (< 5 minutes)

```bash
#!/bin/bash
# rollback-to-keycloak.sh

APP_NAME="$1"

echo "=== INITIATING ROLLBACK ==="
echo "Time: $(date)"

# Step 1: Re-enable Keycloak client
./enable-keycloak-client.sh "${APP_NAME}"

# Step 2: Revert application configuration
kubectl rollout undo deployment/${APP_NAME} -n production

# Step 3: Wait for rollout
kubectl rollout status deployment/${APP_NAME} -n production

# Step 4: Validate Keycloak auth is working
./validate-keycloak-auth.sh "${APP_NAME}"

# Step 5: Notify team
curl -X POST "${SLACK_WEBHOOK}" \
  -H "Content-Type: application/json" \
  -d "{\"text\": \"⚠️ ROLLBACK EXECUTED: ${APP_NAME} reverted to Keycloak\"}"

echo "=== ROLLBACK COMPLETE ==="
```

### Post-Rollback

1. Document the issue in incident management system
2. Schedule post-mortem within 48 hours
3. Update migration timeline
4. Notify stakeholders

---

## Application-Specific Procedures

### Wave 1: Low Risk Applications

| Application | Cutover Time | Rollback Time | Owner |
|-------------|--------------|---------------|-------|
| Internal Wiki | 15 min | 5 min | Platform Team |
| Dev Portal | 15 min | 5 min | Platform Team |
| GitLab | 30 min | 10 min | DevOps |

### Wave 2: Medium Risk Applications

| Application | Cutover Time | Rollback Time | Owner |
|-------------|--------------|---------------|-------|
| HR System | 30 min | 10 min | HR IT |
| Salesforce | 30 min | 10 min | Sales Ops |
| Slack | 45 min | 15 min | IT |
| Jira | 30 min | 10 min | DevOps |

### Wave 3: Critical Applications

| Application | Cutover Time | Rollback Time | Owner |
|-------------|--------------|---------------|-------|
| Customer Portal | 60 min | 15 min | Product |
| Admin Console | 45 min | 10 min | Platform |
| AWS Console | 45 min | 15 min | Cloud Team |
| Kubernetes | 60 min | 20 min | Platform |

---

## Communication Templates

### Pre-Cutover Email

```
Subject: [Scheduled] Identity Provider Migration - {APP_NAME}

Dear {APP_NAME} Users,

As part of our identity infrastructure modernization, we will be migrating
{APP_NAME} authentication from our legacy system to Okta.

**When:** {DATE} at {TIME} ({TIMEZONE})
**Duration:** Approximately {DURATION}
**Impact:** Brief authentication interruption (< 5 minutes)

**What you need to do:**
1. Log out of {APP_NAME} before the maintenance window
2. After maintenance, log in using your Okta credentials
3. If prompted, enroll in MFA

**Questions?** Contact {SUPPORT_EMAIL}

Thank you for your patience.

IT Security Team
```

### Cutover Complete Email

```
Subject: [Complete] Identity Provider Migration - {APP_NAME}

Dear {APP_NAME} Users,

The authentication migration for {APP_NAME} has been completed successfully.

**Status:** ✅ Complete
**New Authentication:** Okta Single Sign-On

**What's new:**
- Faster login experience
- Enhanced security with Adaptive MFA
- Single Sign-On across all company applications

**Need help?** Contact {SUPPORT_EMAIL} or visit {HELP_URL}

IT Security Team
```

---

## Troubleshooting

### Common Issues

| Issue | Symptom | Resolution |
|-------|---------|------------|
| Token validation failed | 401 Unauthorized | Verify Okta issuer URL and client credentials |
| User not found | 403 Forbidden | Check user assignment to Okta app |
| MFA prompt loop | Repeated MFA challenges | Clear browser cookies, verify MFA policy |
| Group claims missing | Authorization failures | Verify groups claim in Okta app settings |
| Session timeout | Frequent re-authentication | Adjust session policy in Okta |

### Escalation Path

1. **L1 Support:** Basic user issues (password reset, MFA enrollment)
2. **L2 Support:** Application configuration issues
3. **L3 Engineering:** Complex technical issues, rollback decisions
4. **Management:** Incident escalation, communication approval

---

*Application Cutover Runbook - IdP Migration Simulation*
