#!/usr/bin/env python3
"""
Vault Secrets Migration Script
Migrates secrets from HashiCorp Vault to cloud-native secret managers.

Supports:
- AWS Secrets Manager
- Azure Key Vault
- GCP Secret Manager

Usage:
    python vault-to-cloud-migration.py --dry-run
    python vault-to-cloud-migration.py --execute --target aws
"""

import argparse
import json
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
from abc import ABC, abstractmethod
import hvac


class SecretMigrator(ABC):
    """Base class for secret migration targets."""

    @abstractmethod
    def create_secret(self, name: str, value: str, metadata: Dict) -> bool:
        pass

    @abstractmethod
    def secret_exists(self, name: str) -> bool:
        pass


class AWSSecretsMigrator(SecretMigrator):
    """Migrate secrets to AWS Secrets Manager."""

    def __init__(self, region: str = "us-east-1"):
        import boto3
        self.client = boto3.client('secretsmanager', region_name=region)
        self.region = region

    def create_secret(self, name: str, value: str, metadata: Dict) -> bool:
        """Create or update secret in AWS Secrets Manager."""
        try:
            # Check if exists
            if self.secret_exists(name):
                # Update existing secret
                self.client.put_secret_value(
                    SecretId=name,
                    SecretString=value
                )
                print(f"  Updated existing secret: {name}")
            else:
                # Create new secret
                self.client.create_secret(
                    Name=name,
                    SecretString=value,
                    Description=f"Migrated from Vault: {metadata.get('vault_path', 'unknown')}",
                    Tags=[
                        {'Key': 'MigratedFrom', 'Value': 'Vault'},
                        {'Key': 'MigrationDate', 'Value': datetime.utcnow().isoformat()},
                        {'Key': 'OriginalPath', 'Value': metadata.get('vault_path', '')}
                    ]
                )
                print(f"  Created new secret: {name}")
            return True
        except Exception as e:
            print(f"  ERROR creating AWS secret {name}: {e}")
            return False

    def secret_exists(self, name: str) -> bool:
        """Check if secret exists in AWS Secrets Manager."""
        try:
            self.client.describe_secret(SecretId=name)
            return True
        except self.client.exceptions.ResourceNotFoundException:
            return False


class AzureKeyVaultMigrator(SecretMigrator):
    """Migrate secrets to Azure Key Vault."""

    def __init__(self, vault_url: str):
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient

        credential = DefaultAzureCredential()
        self.client = SecretClient(vault_url=vault_url, credential=credential)
        self.vault_url = vault_url

    def create_secret(self, name: str, value: str, metadata: Dict) -> bool:
        """Create or update secret in Azure Key Vault."""
        try:
            # Azure Key Vault names can't have underscores, replace with dashes
            azure_name = name.replace('_', '-').replace('/', '-')

            self.client.set_secret(
                azure_name,
                value,
                content_type="text/plain",
                tags={
                    'MigratedFrom': 'Vault',
                    'MigrationDate': datetime.utcnow().isoformat(),
                    'OriginalPath': metadata.get('vault_path', '')
                }
            )
            print(f"  Created/updated Azure secret: {azure_name}")
            return True
        except Exception as e:
            print(f"  ERROR creating Azure secret {name}: {e}")
            return False

    def secret_exists(self, name: str) -> bool:
        """Check if secret exists in Azure Key Vault."""
        azure_name = name.replace('_', '-').replace('/', '-')
        try:
            self.client.get_secret(azure_name)
            return True
        except:
            return False


class GCPSecretMigrator(SecretMigrator):
    """Migrate secrets to GCP Secret Manager."""

    def __init__(self, project_id: str):
        from google.cloud import secretmanager

        self.client = secretmanager.SecretManagerServiceClient()
        self.project_id = project_id
        self.parent = f"projects/{project_id}"

    def create_secret(self, name: str, value: str, metadata: Dict) -> bool:
        """Create or update secret in GCP Secret Manager."""
        try:
            # GCP secret names can't have slashes
            gcp_name = name.replace('/', '-').replace('_', '-')
            secret_path = f"{self.parent}/secrets/{gcp_name}"

            if self.secret_exists(name):
                # Add new version to existing secret
                self.client.add_secret_version(
                    parent=secret_path,
                    payload={"data": value.encode("UTF-8")}
                )
                print(f"  Added new version to GCP secret: {gcp_name}")
            else:
                # Create new secret
                self.client.create_secret(
                    parent=self.parent,
                    secret_id=gcp_name,
                    secret={
                        "replication": {"automatic": {}},
                        "labels": {
                            "migrated-from": "vault",
                            "migration-date": datetime.utcnow().strftime("%Y%m%d")
                        }
                    }
                )
                # Add version with value
                self.client.add_secret_version(
                    parent=secret_path,
                    payload={"data": value.encode("UTF-8")}
                )
                print(f"  Created new GCP secret: {gcp_name}")
            return True
        except Exception as e:
            print(f"  ERROR creating GCP secret {name}: {e}")
            return False

    def secret_exists(self, name: str) -> bool:
        """Check if secret exists in GCP Secret Manager."""
        gcp_name = name.replace('/', '-').replace('_', '-')
        try:
            self.client.get_secret(name=f"{self.parent}/secrets/{gcp_name}")
            return True
        except:
            return False


class VaultMigration:
    """Main migration orchestrator."""

    def __init__(self, vault_url: str, vault_token: str, target: SecretMigrator):
        self.vault = hvac.Client(url=vault_url, token=vault_token)
        self.target = target
        self.stats = {
            'total': 0,
            'migrated': 0,
            'skipped': 0,
            'failed': 0,
            'errors': []
        }

    def get_kv_secrets(self, mount_path: str, path: str = "") -> List[Dict]:
        """Recursively get all KV secrets from Vault."""
        secrets = []

        try:
            response = self.vault.secrets.kv.v2.list_secrets(
                path=path,
                mount_point=mount_path.rstrip('/')
            )
            keys = response.get('data', {}).get('keys', [])

            for key in keys:
                full_path = f"{path}{key}" if path else key

                if key.endswith('/'):
                    # Directory - recurse
                    secrets.extend(self.get_kv_secrets(mount_path, full_path))
                else:
                    # Secret - get value
                    try:
                        secret_data = self.vault.secrets.kv.v2.read_secret_version(
                            path=full_path,
                            mount_point=mount_path.rstrip('/')
                        )
                        secrets.append({
                            'path': full_path,
                            'mount': mount_path,
                            'data': secret_data.get('data', {}).get('data', {}),
                            'metadata': secret_data.get('data', {}).get('metadata', {})
                        })
                    except Exception as e:
                        print(f"  Warning: Could not read {full_path}: {e}")

        except hvac.exceptions.InvalidPath:
            pass
        except Exception as e:
            print(f"Error listing {path}: {e}")

        return secrets

    def migrate_secret(self, secret: Dict, dry_run: bool = True) -> bool:
        """Migrate a single secret to the target."""
        vault_path = f"{secret['mount']}{secret['path']}"
        target_name = vault_path.replace('/', '-').strip('-')

        # Convert secret data to JSON string if multiple keys
        secret_data = secret['data']
        if len(secret_data) == 1:
            # Single key - use value directly
            secret_value = list(secret_data.values())[0]
        else:
            # Multiple keys - JSON encode
            secret_value = json.dumps(secret_data)

        metadata = {
            'vault_path': vault_path,
            'original_keys': list(secret_data.keys()),
            'vault_metadata': secret['metadata']
        }

        if dry_run:
            print(f"  [DRY RUN] Would migrate: {vault_path} -> {target_name}")
            return True
        else:
            return self.target.create_secret(target_name, str(secret_value), metadata)

    def run_migration(self, mounts: List[str], dry_run: bool = True):
        """Run the full migration process."""
        print(f"\n{'='*60}")
        print(f"{'DRY RUN' if dry_run else 'LIVE'} MIGRATION")
        print(f"Time: {datetime.utcnow().isoformat()}")
        print(f"{'='*60}")

        for mount in mounts:
            print(f"\nProcessing mount: {mount}")
            secrets = self.get_kv_secrets(mount)

            for secret in secrets:
                self.stats['total'] += 1
                vault_path = f"{secret['mount']}{secret['path']}"
                print(f"Processing: {vault_path}")

                try:
                    if self.migrate_secret(secret, dry_run):
                        self.stats['migrated'] += 1
                    else:
                        self.stats['failed'] += 1
                except Exception as e:
                    print(f"  ERROR: {e}")
                    self.stats['failed'] += 1
                    self.stats['errors'].append(f"{vault_path}: {e}")

        # Print summary
        print(f"\n{'='*60}")
        print("MIGRATION SUMMARY")
        print(f"{'='*60}")
        print(f"Total secrets: {self.stats['total']}")
        print(f"Migrated: {self.stats['migrated']}")
        print(f"Skipped: {self.stats['skipped']}")
        print(f"Failed: {self.stats['failed']}")

        if self.stats['errors']:
            print("\nErrors:")
            for error in self.stats['errors']:
                print(f"  - {error}")

        return self.stats


def main():
    parser = argparse.ArgumentParser(description='Vault to Cloud Secrets Migration')
    parser.add_argument('--dry-run', action='store_true', help='Simulate migration')
    parser.add_argument('--execute', action='store_true', help='Execute migration')
    parser.add_argument('--target', choices=['aws', 'azure', 'gcp'], required=True,
                        help='Target cloud provider')
    parser.add_argument('--mounts', nargs='+', default=['secret/'],
                        help='Vault mount paths to migrate')

    # Vault options
    parser.add_argument('--vault-url', default=os.getenv('VAULT_ADDR', 'http://localhost:8200'))
    parser.add_argument('--vault-token', default=os.getenv('VAULT_TOKEN'))

    # AWS options
    parser.add_argument('--aws-region', default=os.getenv('AWS_REGION', 'us-east-1'))

    # Azure options
    parser.add_argument('--azure-vault-url', default=os.getenv('AZURE_KEYVAULT_URL'))

    # GCP options
    parser.add_argument('--gcp-project', default=os.getenv('GCP_PROJECT'))

    args = parser.parse_args()

    if not args.dry_run and not args.execute:
        print("ERROR: Must specify --dry-run or --execute")
        exit(1)

    if not args.vault_token:
        print("ERROR: Vault token required. Set VAULT_TOKEN or use --vault-token")
        exit(1)

    # Initialize target
    if args.target == 'aws':
        target = AWSSecretsMigrator(region=args.aws_region)
    elif args.target == 'azure':
        if not args.azure_vault_url:
            print("ERROR: Azure Key Vault URL required")
            exit(1)
        target = AzureKeyVaultMigrator(vault_url=args.azure_vault_url)
    elif args.target == 'gcp':
        if not args.gcp_project:
            print("ERROR: GCP project ID required")
            exit(1)
        target = GCPSecretMigrator(project_id=args.gcp_project)

    # Run migration
    migration = VaultMigration(
        vault_url=args.vault_url,
        vault_token=args.vault_token,
        target=target
    )

    migration.run_migration(
        mounts=args.mounts,
        dry_run=args.dry_run
    )


if __name__ == '__main__':
    main()
