#!/usr/bin/env python3
"""
Keycloak Audit Script
Exports and analyzes Keycloak realm configuration for migration planning.

Usage:
    python keycloak-audit.py --realm production --output keycloak-export.json
"""

import argparse
import json
import requests
from datetime import datetime
from typing import Dict, List, Any
import os

class KeycloakAuditor:
    """Audit Keycloak realm for migration to Okta."""

    def __init__(self, server_url: str, realm: str, admin_user: str, admin_pass: str):
        self.server_url = server_url.rstrip('/')
        self.realm = realm
        self.admin_user = admin_user
        self.admin_pass = admin_pass
        self.token = None

    def authenticate(self) -> bool:
        """Authenticate to Keycloak admin API."""
        token_url = f"{self.server_url}/realms/master/protocol/openid-connect/token"

        payload = {
            'client_id': 'admin-cli',
            'username': self.admin_user,
            'password': self.admin_pass,
            'grant_type': 'password'
        }

        try:
            response = requests.post(token_url, data=payload)
            response.raise_for_status()
            self.token = response.json()['access_token']
            return True
        except requests.exceptions.RequestException as e:
            print(f"Authentication failed: {e}")
            return False

    def _get_headers(self) -> Dict[str, str]:
        """Return authorization headers."""
        return {
            'Authorization': f'Bearer {self.token}',
            'Content-Type': 'application/json'
        }

    def get_realm_config(self) -> Dict[str, Any]:
        """Export full realm configuration."""
        url = f"{self.server_url}/admin/realms/{self.realm}"
        response = requests.get(url, headers=self._get_headers())
        response.raise_for_status()
        return response.json()

    def get_users(self, max_users: int = 1000) -> List[Dict]:
        """Get all users in the realm."""
        users = []
        first = 0
        batch_size = 100

        while first < max_users:
            url = f"{self.server_url}/admin/realms/{self.realm}/users"
            params = {'first': first, 'max': batch_size}
            response = requests.get(url, headers=self._get_headers(), params=params)
            response.raise_for_status()

            batch = response.json()
            if not batch:
                break

            users.extend(batch)
            first += batch_size

        return users

    def get_groups(self) -> List[Dict]:
        """Get all groups in the realm."""
        url = f"{self.server_url}/admin/realms/{self.realm}/groups"
        response = requests.get(url, headers=self._get_headers())
        response.raise_for_status()
        return response.json()

    def get_clients(self) -> List[Dict]:
        """Get all clients (applications) in the realm."""
        url = f"{self.server_url}/admin/realms/{self.realm}/clients"
        response = requests.get(url, headers=self._get_headers())
        response.raise_for_status()
        return response.json()

    def get_roles(self) -> Dict[str, List[Dict]]:
        """Get realm and client roles."""
        # Realm roles
        realm_url = f"{self.server_url}/admin/realms/{self.realm}/roles"
        realm_response = requests.get(realm_url, headers=self._get_headers())
        realm_response.raise_for_status()

        return {
            'realm_roles': realm_response.json(),
            'client_roles': {}  # Populated per-client if needed
        }

    def get_identity_providers(self) -> List[Dict]:
        """Get configured identity providers (federation)."""
        url = f"{self.server_url}/admin/realms/{self.realm}/identity-provider/instances"
        response = requests.get(url, headers=self._get_headers())
        response.raise_for_status()
        return response.json()

    def get_authentication_flows(self) -> List[Dict]:
        """Get authentication flows."""
        url = f"{self.server_url}/admin/realms/{self.realm}/authentication/flows"
        response = requests.get(url, headers=self._get_headers())
        response.raise_for_status()
        return response.json()

    def analyze_for_migration(self, export_data: Dict) -> Dict[str, Any]:
        """Analyze exported data and generate migration recommendations."""

        users = export_data.get('users', [])
        clients = export_data.get('clients', [])
        groups = export_data.get('groups', [])
        idps = export_data.get('identity_providers', [])

        # Categorize clients by protocol
        oidc_clients = [c for c in clients if c.get('protocol') == 'openid-connect']
        saml_clients = [c for c in clients if c.get('protocol') == 'saml']

        # Identify service accounts
        service_accounts = [u for u in users if u.get('serviceAccountClientId')]
        human_users = [u for u in users if not u.get('serviceAccountClientId')]

        # Check for MFA
        users_with_otp = [u for u in users if any(
            cred.get('type') == 'otp' for cred in u.get('credentials', [])
        )]

        analysis = {
            'summary': {
                'total_users': len(users),
                'human_users': len(human_users),
                'service_accounts': len(service_accounts),
                'total_groups': len(groups),
                'total_clients': len(clients),
                'oidc_clients': len(oidc_clients),
                'saml_clients': len(saml_clients),
                'identity_providers': len(idps),
                'mfa_enabled_users': len(users_with_otp),
                'mfa_coverage': f"{(len(users_with_otp) / max(len(human_users), 1)) * 100:.1f}%"
            },
            'migration_complexity': self._calculate_complexity(export_data),
            'recommendations': [],
            'risks': [],
            'okta_mapping': {
                'users': 'Universal Directory',
                'groups': 'Okta Groups',
                'oidc_clients': 'OIDC Applications',
                'saml_clients': 'SAML Applications',
                'identity_providers': 'Identity Providers (Routing Rules)',
                'authentication_flows': 'Authentication Policies'
            }
        }

        # Generate recommendations
        if len(service_accounts) > 0:
            analysis['recommendations'].append({
                'category': 'Service Accounts',
                'finding': f'{len(service_accounts)} service accounts detected',
                'recommendation': 'Migrate to Okta API tokens or OAuth 2.0 client credentials',
                'effort': 'Medium'
            })

        if len(saml_clients) > 0:
            analysis['recommendations'].append({
                'category': 'SAML Applications',
                'finding': f'{len(saml_clients)} SAML clients detected',
                'recommendation': 'Use Okta SAML app catalog or custom SAML configuration',
                'effort': 'Low'
            })

        if len(idps) > 0:
            analysis['recommendations'].append({
                'category': 'Identity Federation',
                'finding': f'{len(idps)} identity providers configured',
                'recommendation': 'Configure as Okta Identity Providers with routing rules',
                'effort': 'Medium'
            })

        mfa_coverage = len(users_with_otp) / max(len(human_users), 1)
        if mfa_coverage < 1.0:
            analysis['risks'].append({
                'category': 'Security',
                'risk': f'Only {mfa_coverage*100:.0f}% MFA coverage',
                'mitigation': 'Enforce MFA during Okta migration via authentication policies',
                'priority': 'High'
            })

        return analysis

    def _calculate_complexity(self, export_data: Dict) -> str:
        """Calculate migration complexity score."""
        score = 0

        users = len(export_data.get('users', []))
        clients = len(export_data.get('clients', []))
        idps = len(export_data.get('identity_providers', []))

        # User count
        if users < 100:
            score += 1
        elif users < 500:
            score += 2
        elif users < 2000:
            score += 3
        else:
            score += 5

        # Client count
        if clients < 10:
            score += 1
        elif clients < 25:
            score += 2
        elif clients < 50:
            score += 3
        else:
            score += 5

        # Federation
        score += len(idps) * 2

        if score <= 4:
            return 'Low'
        elif score <= 8:
            return 'Medium'
        else:
            return 'High'

    def full_audit(self) -> Dict[str, Any]:
        """Perform full realm audit."""
        print(f"Starting audit of realm: {self.realm}")

        export_data = {
            'metadata': {
                'realm': self.realm,
                'server': self.server_url,
                'export_date': datetime.utcnow().isoformat(),
                'tool_version': '1.0.0'
            },
            'realm_config': self.get_realm_config(),
            'users': self.get_users(),
            'groups': self.get_groups(),
            'clients': self.get_clients(),
            'roles': self.get_roles(),
            'identity_providers': self.get_identity_providers(),
            'authentication_flows': self.get_authentication_flows()
        }

        # Add analysis
        export_data['migration_analysis'] = self.analyze_for_migration(export_data)

        return export_data


def main():
    parser = argparse.ArgumentParser(description='Keycloak Migration Audit Tool')
    parser.add_argument('--server', default=os.getenv('KEYCLOAK_URL', 'http://localhost:8080'),
                        help='Keycloak server URL')
    parser.add_argument('--realm', required=True, help='Realm to audit')
    parser.add_argument('--admin-user', default=os.getenv('KEYCLOAK_ADMIN', 'admin'),
                        help='Admin username')
    parser.add_argument('--admin-pass', default=os.getenv('KEYCLOAK_ADMIN_PASSWORD', 'admin'),
                        help='Admin password')
    parser.add_argument('--output', default='keycloak-export.json',
                        help='Output file path')

    args = parser.parse_args()

    auditor = KeycloakAuditor(
        server_url=args.server,
        realm=args.realm,
        admin_user=args.admin_user,
        admin_pass=args.admin_pass
    )

    print(f"Connecting to Keycloak at {args.server}...")
    if not auditor.authenticate():
        print("Failed to authenticate. Check credentials.")
        exit(1)

    print("Authentication successful. Starting audit...")
    export_data = auditor.full_audit()

    # Write output
    with open(args.output, 'w') as f:
        json.dump(export_data, f, indent=2, default=str)

    print(f"\nAudit complete. Output written to: {args.output}")

    # Print summary
    analysis = export_data['migration_analysis']
    print("\n" + "="*60)
    print("MIGRATION ANALYSIS SUMMARY")
    print("="*60)
    print(f"Total Users: {analysis['summary']['total_users']}")
    print(f"  - Human Users: {analysis['summary']['human_users']}")
    print(f"  - Service Accounts: {analysis['summary']['service_accounts']}")
    print(f"Total Groups: {analysis['summary']['total_groups']}")
    print(f"Total Clients: {analysis['summary']['total_clients']}")
    print(f"  - OIDC: {analysis['summary']['oidc_clients']}")
    print(f"  - SAML: {analysis['summary']['saml_clients']}")
    print(f"Identity Providers: {analysis['summary']['identity_providers']}")
    print(f"MFA Coverage: {analysis['summary']['mfa_coverage']}")
    print(f"\nMigration Complexity: {analysis['migration_complexity']}")
    print("="*60)


if __name__ == '__main__':
    main()
