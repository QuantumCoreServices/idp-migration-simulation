#!/usr/bin/env python3
"""
Keycloak to Okta User Sync Script
Syncs users and groups from Keycloak to Okta during parallel deployment.

Usage:
    python sync-users.py --dry-run
    python sync-users.py --execute
"""

import argparse
import json
import requests
from typing import Dict, List, Any, Optional
from datetime import datetime
import os
import hashlib


class KeycloakClient:
    """Keycloak API client."""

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
        except Exception as e:
            print(f"Keycloak auth failed: {e}")
            return False

    def _headers(self) -> Dict[str, str]:
        return {'Authorization': f'Bearer {self.token}', 'Content-Type': 'application/json'}

    def get_users(self) -> List[Dict]:
        """Get all users from Keycloak."""
        url = f"{self.server_url}/admin/realms/{self.realm}/users"
        params = {'max': 1000}
        response = requests.get(url, headers=self._headers(), params=params)
        response.raise_for_status()
        return response.json()

    def get_groups(self) -> List[Dict]:
        """Get all groups from Keycloak."""
        url = f"{self.server_url}/admin/realms/{self.realm}/groups"
        response = requests.get(url, headers=self._headers())
        response.raise_for_status()
        return response.json()

    def get_user_groups(self, user_id: str) -> List[Dict]:
        """Get groups for a specific user."""
        url = f"{self.server_url}/admin/realms/{self.realm}/users/{user_id}/groups"
        response = requests.get(url, headers=self._headers())
        response.raise_for_status()
        return response.json()


class OktaClient:
    """Okta API client."""

    def __init__(self, org_name: str, api_token: str, base_url: str = "okta.com"):
        self.base_url = f"https://{org_name}.{base_url}"
        self.api_token = api_token

    def _headers(self) -> Dict[str, str]:
        return {
            'Authorization': f'SSWS {self.api_token}',
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        }

    def get_users(self) -> List[Dict]:
        """Get all users from Okta."""
        url = f"{self.base_url}/api/v1/users"
        users = []
        while url:
            response = requests.get(url, headers=self._headers())
            response.raise_for_status()
            users.extend(response.json())
            # Handle pagination
            url = response.links.get('next', {}).get('url')
        return users

    def get_groups(self) -> List[Dict]:
        """Get all groups from Okta."""
        url = f"{self.base_url}/api/v1/groups"
        groups = []
        while url:
            response = requests.get(url, headers=self._headers())
            response.raise_for_status()
            groups.extend(response.json())
            url = response.links.get('next', {}).get('url')
        return groups

    def find_user_by_email(self, email: str) -> Optional[Dict]:
        """Find Okta user by email."""
        url = f"{self.base_url}/api/v1/users"
        params = {'search': f'profile.email eq "{email}"'}
        response = requests.get(url, headers=self._headers(), params=params)
        response.raise_for_status()
        users = response.json()
        return users[0] if users else None

    def find_group_by_name(self, name: str) -> Optional[Dict]:
        """Find Okta group by name."""
        url = f"{self.base_url}/api/v1/groups"
        params = {'q': name}
        response = requests.get(url, headers=self._headers(), params=params)
        response.raise_for_status()
        groups = response.json()
        return next((g for g in groups if g['profile']['name'] == name), None)

    def create_user(self, profile: Dict, activate: bool = False) -> Dict:
        """Create a new user in Okta."""
        url = f"{self.base_url}/api/v1/users"
        params = {'activate': str(activate).lower()}

        payload = {
            'profile': profile
        }

        response = requests.post(url, headers=self._headers(), json=payload, params=params)
        response.raise_for_status()
        return response.json()

    def create_group(self, name: str, description: str = "") -> Dict:
        """Create a new group in Okta."""
        url = f"{self.base_url}/api/v1/groups"
        payload = {
            'profile': {
                'name': name,
                'description': description
            }
        }
        response = requests.post(url, headers=self._headers(), json=payload)
        response.raise_for_status()
        return response.json()

    def add_user_to_group(self, user_id: str, group_id: str) -> bool:
        """Add user to a group."""
        url = f"{self.base_url}/api/v1/groups/{group_id}/users/{user_id}"
        response = requests.put(url, headers=self._headers())
        return response.status_code == 204


class UserSyncer:
    """Syncs users and groups from Keycloak to Okta."""

    def __init__(self, keycloak: KeycloakClient, okta: OktaClient):
        self.keycloak = keycloak
        self.okta = okta
        self.stats = {
            'users_created': 0,
            'users_updated': 0,
            'users_skipped': 0,
            'groups_created': 0,
            'groups_skipped': 0,
            'memberships_added': 0,
            'errors': []
        }

    def map_keycloak_user_to_okta(self, kc_user: Dict) -> Dict:
        """Map Keycloak user profile to Okta profile."""
        return {
            'firstName': kc_user.get('firstName', 'Unknown'),
            'lastName': kc_user.get('lastName', 'Unknown'),
            'email': kc_user.get('email'),
            'login': kc_user.get('email'),  # Use email as login
            'secondEmail': kc_user.get('attributes', {}).get('secondEmail', [''])[0] if kc_user.get('attributes') else '',
            'department': kc_user.get('attributes', {}).get('department', [''])[0] if kc_user.get('attributes') else '',
            'title': kc_user.get('attributes', {}).get('title', [''])[0] if kc_user.get('attributes') else '',
            # Custom attribute to track migration source
            'migratedFrom': 'keycloak',
            'keycloakId': kc_user.get('id')
        }

    def sync_groups(self, dry_run: bool = True) -> Dict[str, str]:
        """Sync groups from Keycloak to Okta. Returns mapping of KC group name to Okta group ID."""
        print("\n=== Syncing Groups ===")
        kc_groups = self.keycloak.get_groups()
        group_mapping = {}

        for kc_group in kc_groups:
            group_name = kc_group['name']
            print(f"Processing group: {group_name}")

            # Check if group exists in Okta
            okta_group = self.okta.find_group_by_name(group_name)

            if okta_group:
                print(f"  Group exists in Okta: {okta_group['id']}")
                group_mapping[group_name] = okta_group['id']
                self.stats['groups_skipped'] += 1
            else:
                if dry_run:
                    print(f"  [DRY RUN] Would create group: {group_name}")
                    group_mapping[group_name] = f"dry-run-{group_name}"
                else:
                    try:
                        new_group = self.okta.create_group(
                            name=group_name,
                            description=f"Migrated from Keycloak: {kc_group.get('path', '')}"
                        )
                        print(f"  Created group: {new_group['id']}")
                        group_mapping[group_name] = new_group['id']
                        self.stats['groups_created'] += 1
                    except Exception as e:
                        print(f"  ERROR creating group: {e}")
                        self.stats['errors'].append(f"Group {group_name}: {e}")

        return group_mapping

    def sync_users(self, group_mapping: Dict[str, str], dry_run: bool = True):
        """Sync users from Keycloak to Okta."""
        print("\n=== Syncing Users ===")
        kc_users = self.keycloak.get_users()

        for kc_user in kc_users:
            email = kc_user.get('email')
            if not email:
                print(f"Skipping user without email: {kc_user.get('username')}")
                self.stats['users_skipped'] += 1
                continue

            # Skip service accounts
            if kc_user.get('serviceAccountClientId'):
                print(f"Skipping service account: {email}")
                self.stats['users_skipped'] += 1
                continue

            print(f"Processing user: {email}")

            # Check if user exists in Okta
            okta_user = self.okta.find_user_by_email(email)

            if okta_user:
                print(f"  User exists in Okta: {okta_user['id']}")
                self.stats['users_skipped'] += 1
                user_id = okta_user['id']
            else:
                okta_profile = self.map_keycloak_user_to_okta(kc_user)

                if dry_run:
                    print(f"  [DRY RUN] Would create user: {email}")
                    print(f"    Profile: {json.dumps(okta_profile, indent=2)}")
                    user_id = f"dry-run-{email}"
                    self.stats['users_created'] += 1
                else:
                    try:
                        new_user = self.okta.create_user(okta_profile, activate=False)
                        print(f"  Created user: {new_user['id']}")
                        user_id = new_user['id']
                        self.stats['users_created'] += 1
                    except Exception as e:
                        print(f"  ERROR creating user: {e}")
                        self.stats['errors'].append(f"User {email}: {e}")
                        continue

            # Sync group memberships
            kc_user_groups = self.keycloak.get_user_groups(kc_user['id'])
            for kc_group in kc_user_groups:
                group_name = kc_group['name']
                okta_group_id = group_mapping.get(group_name)

                if okta_group_id and not okta_group_id.startswith('dry-run'):
                    if dry_run:
                        print(f"  [DRY RUN] Would add to group: {group_name}")
                    else:
                        try:
                            if self.okta.add_user_to_group(user_id, okta_group_id):
                                print(f"  Added to group: {group_name}")
                                self.stats['memberships_added'] += 1
                        except Exception as e:
                            print(f"  ERROR adding to group {group_name}: {e}")
                            self.stats['errors'].append(f"Membership {email} -> {group_name}: {e}")

    def run_sync(self, dry_run: bool = True):
        """Run full sync process."""
        print(f"\n{'='*60}")
        print(f"Starting {'DRY RUN' if dry_run else 'LIVE'} Sync")
        print(f"Time: {datetime.utcnow().isoformat()}")
        print(f"{'='*60}")

        # First sync groups
        group_mapping = self.sync_groups(dry_run)

        # Then sync users
        self.sync_users(group_mapping, dry_run)

        # Print summary
        print(f"\n{'='*60}")
        print("SYNC SUMMARY")
        print(f"{'='*60}")
        print(f"Groups created: {self.stats['groups_created']}")
        print(f"Groups skipped: {self.stats['groups_skipped']}")
        print(f"Users created: {self.stats['users_created']}")
        print(f"Users skipped: {self.stats['users_skipped']}")
        print(f"Memberships added: {self.stats['memberships_added']}")
        print(f"Errors: {len(self.stats['errors'])}")

        if self.stats['errors']:
            print("\nErrors:")
            for error in self.stats['errors']:
                print(f"  - {error}")

        return self.stats


def main():
    parser = argparse.ArgumentParser(description='Keycloak to Okta User Sync')
    parser.add_argument('--dry-run', action='store_true', help='Simulate sync without making changes')
    parser.add_argument('--execute', action='store_true', help='Execute the sync (make changes)')

    # Keycloak options
    parser.add_argument('--kc-url', default=os.getenv('KEYCLOAK_URL', 'http://localhost:8080'))
    parser.add_argument('--kc-realm', default=os.getenv('KEYCLOAK_REALM', 'production'))
    parser.add_argument('--kc-user', default=os.getenv('KEYCLOAK_ADMIN', 'admin'))
    parser.add_argument('--kc-pass', default=os.getenv('KEYCLOAK_ADMIN_PASSWORD', 'admin'))

    # Okta options
    parser.add_argument('--okta-org', default=os.getenv('OKTA_ORG_NAME'))
    parser.add_argument('--okta-token', default=os.getenv('OKTA_API_TOKEN'))
    parser.add_argument('--okta-base', default=os.getenv('OKTA_BASE_URL', 'okta.com'))

    args = parser.parse_args()

    if not args.dry_run and not args.execute:
        print("ERROR: Must specify --dry-run or --execute")
        parser.print_help()
        exit(1)

    if args.execute and args.dry_run:
        print("ERROR: Cannot specify both --dry-run and --execute")
        exit(1)

    if not args.okta_org or not args.okta_token:
        print("ERROR: Okta credentials required. Set OKTA_ORG_NAME and OKTA_API_TOKEN")
        exit(1)

    # Initialize clients
    keycloak = KeycloakClient(
        server_url=args.kc_url,
        realm=args.kc_realm,
        admin_user=args.kc_user,
        admin_pass=args.kc_pass
    )

    okta = OktaClient(
        org_name=args.okta_org,
        api_token=args.okta_token,
        base_url=args.okta_base
    )

    # Authenticate to Keycloak
    print(f"Connecting to Keycloak at {args.kc_url}...")
    if not keycloak.authenticate():
        print("Failed to authenticate to Keycloak")
        exit(1)
    print("Keycloak authentication successful")

    # Test Okta connection
    print(f"Testing Okta connection...")
    try:
        okta.get_groups()
        print("Okta connection successful")
    except Exception as e:
        print(f"Okta connection failed: {e}")
        exit(1)

    # Run sync
    syncer = UserSyncer(keycloak, okta)
    stats = syncer.run_sync(dry_run=args.dry_run)

    # Exit with error if there were failures
    if stats['errors']:
        exit(1)


if __name__ == '__main__':
    main()
