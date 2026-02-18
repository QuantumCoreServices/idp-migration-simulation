#!/usr/bin/env python3
"""
Vault Secrets Inventory Script
Inventories all secrets in HashiCorp Vault for migration planning.
NOTE: Does NOT export actual secret values - only metadata and structure.

Usage:
    python vault-inventory.py --output vault-inventory.json
"""

import argparse
import json
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
import hvac


class VaultInventory:
    """Inventory Vault secrets for migration planning."""

    def __init__(self, vault_url: str, token: str):
        self.client = hvac.Client(url=vault_url, token=token)
        self.inventory = {
            'metadata': {
                'vault_url': vault_url,
                'inventory_date': datetime.utcnow().isoformat(),
                'tool_version': '1.0.0'
            },
            'secrets_engines': [],
            'auth_methods': [],
            'policies': [],
            'secrets_summary': {},
            'migration_recommendations': []
        }

    def verify_connection(self) -> bool:
        """Verify Vault connection and authentication."""
        try:
            if self.client.is_authenticated():
                print("Successfully authenticated to Vault")
                return True
            else:
                print("Authentication failed")
                return False
        except Exception as e:
            print(f"Connection error: {e}")
            return False

    def list_secrets_engines(self) -> List[Dict]:
        """List all secrets engines."""
        try:
            engines = self.client.sys.list_mounted_secrets_engines()
            engine_list = []

            for path, config in engines.get('data', engines).items():
                engine_info = {
                    'path': path,
                    'type': config.get('type'),
                    'description': config.get('description', ''),
                    'options': config.get('options', {}),
                    'migration_target': self._get_migration_target(config.get('type'))
                }
                engine_list.append(engine_info)

            self.inventory['secrets_engines'] = engine_list
            return engine_list
        except Exception as e:
            print(f"Error listing secrets engines: {e}")
            return []

    def _get_migration_target(self, engine_type: str) -> Dict[str, str]:
        """Determine migration target for each engine type."""
        targets = {
            'kv': {
                'primary': 'AWS Secrets Manager / Azure Key Vault / GCP Secret Manager',
                'alternative': 'Okta Workflows (for app credentials)',
                'notes': 'Static secrets can migrate to cloud-native secret managers'
            },
            'kv-v2': {
                'primary': 'AWS Secrets Manager / Azure Key Vault / GCP Secret Manager',
                'alternative': 'Okta Workflows (for app credentials)',
                'notes': 'Versioned secrets; maintain version history during migration'
            },
            'aws': {
                'primary': 'AWS IAM Roles (Workload Identity)',
                'alternative': 'Cloud-native IAM with OIDC federation',
                'notes': 'Replace dynamic credentials with IAM role assumption via Okta'
            },
            'database': {
                'primary': 'Cloud IAM Database Authentication',
                'alternative': 'Cloud-native secret rotation (AWS RDS IAM, Azure AD)',
                'notes': 'Prefer IAM authentication over dynamic credentials where possible'
            },
            'pki': {
                'primary': 'AWS Private CA / Azure Key Vault / GCP Certificate Authority',
                'alternative': 'Okta Global Access (for mTLS)',
                'notes': 'Consider OGA for client certificates; cloud CA for server certs'
            },
            'ssh': {
                'primary': 'Okta Advanced Server Access (ASA)',
                'alternative': 'Cloud-native SSH key management',
                'notes': 'Okta ASA provides certificate-based SSH with identity-aware access'
            },
            'transit': {
                'primary': 'AWS KMS / Azure Key Vault / GCP Cloud KMS',
                'alternative': 'Application-level encryption libraries',
                'notes': 'Transit engine maps directly to cloud KMS services'
            },
            'identity': {
                'primary': 'Okta Universal Directory',
                'alternative': 'Cloud IAM (AWS IAM, Azure AD)',
                'notes': 'Vault identity maps to Okta groups and attributes'
            }
        }

        return targets.get(engine_type, {
            'primary': 'Manual review required',
            'alternative': 'Consult migration team',
            'notes': f'Unknown engine type: {engine_type}'
        })

    def inventory_kv_secrets(self, mount_path: str) -> Dict[str, Any]:
        """Inventory KV secrets (metadata only, NOT values)."""
        secrets = {
            'mount_path': mount_path,
            'secret_count': 0,
            'paths': [],
            'total_versions': 0
        }

        try:
            # List secrets at root
            self._recursive_list_kv(mount_path, '', secrets)
        except Exception as e:
            secrets['error'] = str(e)

        return secrets

    def _recursive_list_kv(self, mount: str, path: str, secrets: Dict):
        """Recursively list KV secrets (paths only)."""
        try:
            full_path = f"{mount}metadata/{path}" if path else f"{mount}metadata/"

            response = self.client.secrets.kv.v2.list_secrets(
                path=path or '',
                mount_point=mount.rstrip('/')
            )

            keys = response.get('data', {}).get('keys', [])

            for key in keys:
                full_key = f"{path}{key}" if path else key

                if key.endswith('/'):
                    # It's a directory, recurse
                    self._recursive_list_kv(mount, full_key, secrets)
                else:
                    # It's a secret
                    secrets['secret_count'] += 1
                    secrets['paths'].append(full_key)

                    # Get metadata (version count)
                    try:
                        metadata = self.client.secrets.kv.v2.read_secret_metadata(
                            path=full_key,
                            mount_point=mount.rstrip('/')
                        )
                        versions = metadata.get('data', {}).get('versions', {})
                        secrets['total_versions'] += len(versions)
                    except:
                        pass

        except hvac.exceptions.InvalidPath:
            pass
        except Exception as e:
            print(f"Error listing {path}: {e}")

    def list_auth_methods(self) -> List[Dict]:
        """List all authentication methods."""
        try:
            methods = self.client.sys.list_auth_methods()
            method_list = []

            for path, config in methods.get('data', methods).items():
                method_info = {
                    'path': path,
                    'type': config.get('type'),
                    'description': config.get('description', ''),
                    'okta_equivalent': self._get_auth_equivalent(config.get('type'))
                }
                method_list.append(method_info)

            self.inventory['auth_methods'] = method_list
            return method_list
        except Exception as e:
            print(f"Error listing auth methods: {e}")
            return []

    def _get_auth_equivalent(self, auth_type: str) -> str:
        """Map Vault auth method to Okta equivalent."""
        mapping = {
            'token': 'Okta API Tokens',
            'userpass': 'Okta Universal Directory (username/password)',
            'ldap': 'Okta LDAP Interface or AD Agent',
            'oidc': 'Okta as OIDC Provider',
            'jwt': 'Okta JWT/OAuth 2.0',
            'approle': 'Okta OAuth 2.0 Client Credentials',
            'aws': 'Okta + AWS IAM OIDC Federation',
            'azure': 'Okta + Azure AD Integration',
            'gcp': 'Okta + GCP Workload Identity',
            'kubernetes': 'Okta + Kubernetes OIDC',
            'cert': 'Okta Global Access (mTLS)',
            'github': 'Okta + GitHub Enterprise (SAML/OIDC)'
        }
        return mapping.get(auth_type, f'Manual mapping required for {auth_type}')

    def list_policies(self) -> List[Dict]:
        """List all policies."""
        try:
            policies = self.client.sys.list_policies()
            policy_list = []

            for policy_name in policies.get('data', {}).get('policies', []):
                if policy_name not in ['root', 'default']:
                    try:
                        policy_content = self.client.sys.read_policy(policy_name)
                        policy_info = {
                            'name': policy_name,
                            'rules_preview': policy_content.get('data', {}).get('rules', '')[:500],
                            'okta_mapping': 'Okta Groups + Application Assignments'
                        }
                        policy_list.append(policy_info)
                    except:
                        policy_list.append({'name': policy_name, 'error': 'Could not read policy'})

            self.inventory['policies'] = policy_list
            return policy_list
        except Exception as e:
            print(f"Error listing policies: {e}")
            return []

    def generate_recommendations(self) -> List[Dict]:
        """Generate migration recommendations based on inventory."""
        recommendations = []

        # Analyze secrets engines
        for engine in self.inventory.get('secrets_engines', []):
            if engine['type'] in ['kv', 'kv-v2']:
                recommendations.append({
                    'category': 'Secrets Migration',
                    'engine': engine['path'],
                    'recommendation': 'Migrate KV secrets to cloud-native secret managers',
                    'steps': [
                        '1. Export secret paths (this inventory)',
                        '2. Determine per-secret cloud destination',
                        '3. Create cloud secrets with same naming',
                        '4. Update applications to use cloud SDK',
                        '5. Validate and decommission Vault path'
                    ],
                    'effort': 'Medium',
                    'risk': 'Low'
                })
            elif engine['type'] == 'ssh':
                recommendations.append({
                    'category': 'Server Access',
                    'engine': engine['path'],
                    'recommendation': 'Replace SSH secrets engine with Okta ASA',
                    'steps': [
                        '1. Deploy Okta ASA server agents',
                        '2. Configure SSH certificate authentication',
                        '3. Map Vault roles to Okta groups',
                        '4. Test certificate-based access',
                        '5. Disable Vault SSH signing'
                    ],
                    'effort': 'High',
                    'risk': 'Medium'
                })
            elif engine['type'] == 'pki':
                recommendations.append({
                    'category': 'PKI Migration',
                    'engine': engine['path'],
                    'recommendation': 'Migrate PKI to cloud CA or OGA',
                    'steps': [
                        '1. Inventory all issued certificates',
                        '2. Set up cloud CA (AWS/Azure/GCP)',
                        '3. Issue new certificates from cloud CA',
                        '4. Update applications to trust new CA',
                        '5. Rotate all certificates to new CA'
                    ],
                    'effort': 'High',
                    'risk': 'High'
                })

        self.inventory['migration_recommendations'] = recommendations
        return recommendations

    def full_inventory(self) -> Dict[str, Any]:
        """Perform full Vault inventory."""
        print("Starting Vault inventory...")

        # List secrets engines
        print("Listing secrets engines...")
        self.list_secrets_engines()

        # Inventory KV secrets (paths only)
        print("Inventorying KV secrets...")
        kv_summary = {}
        for engine in self.inventory['secrets_engines']:
            if engine['type'] in ['kv', 'kv-v2']:
                print(f"  Scanning {engine['path']}...")
                kv_summary[engine['path']] = self.inventory_kv_secrets(engine['path'])
        self.inventory['secrets_summary'] = kv_summary

        # List auth methods
        print("Listing auth methods...")
        self.list_auth_methods()

        # List policies
        print("Listing policies...")
        self.list_policies()

        # Generate recommendations
        print("Generating migration recommendations...")
        self.generate_recommendations()

        return self.inventory


def main():
    parser = argparse.ArgumentParser(description='Vault Migration Inventory Tool')
    parser.add_argument('--vault-url', default=os.getenv('VAULT_ADDR', 'http://localhost:8200'),
                        help='Vault server URL')
    parser.add_argument('--token', default=os.getenv('VAULT_TOKEN'),
                        help='Vault token')
    parser.add_argument('--output', default='vault-inventory.json',
                        help='Output file path')

    args = parser.parse_args()

    if not args.token:
        print("Error: Vault token required. Set VAULT_TOKEN or use --token")
        exit(1)

    inventory = VaultInventory(
        vault_url=args.vault_url,
        token=args.token
    )

    print(f"Connecting to Vault at {args.vault_url}...")
    if not inventory.verify_connection():
        exit(1)

    result = inventory.full_inventory()

    # Write output
    with open(args.output, 'w') as f:
        json.dump(result, f, indent=2, default=str)

    print(f"\nInventory complete. Output written to: {args.output}")

    # Print summary
    print("\n" + "="*60)
    print("VAULT INVENTORY SUMMARY")
    print("="*60)
    print(f"Secrets Engines: {len(result['secrets_engines'])}")
    for engine in result['secrets_engines']:
        print(f"  - {engine['path']} ({engine['type']})")
    print(f"\nAuth Methods: {len(result['auth_methods'])}")
    for method in result['auth_methods']:
        print(f"  - {method['path']} ({method['type']})")
    print(f"\nPolicies: {len(result['policies'])}")
    print(f"\nKV Secrets Summary:")
    for path, summary in result.get('secrets_summary', {}).items():
        print(f"  - {path}: {summary.get('secret_count', 0)} secrets")
    print(f"\nRecommendations: {len(result['migration_recommendations'])}")
    print("="*60)


if __name__ == '__main__':
    main()
