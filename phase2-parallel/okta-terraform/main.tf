# Okta Configuration for Migration
# Phase 2: Parallel Deployment alongside Keycloak
# Author: Sheniah Ferguson

terraform {
  required_version = ">= 1.0"

  required_providers {
    okta = {
      source  = "okta/okta"
      version = "~> 4.0"
    }
  }
}

provider "okta" {
  org_name  = var.okta_org_name
  base_url  = var.okta_base_url
  api_token = var.okta_api_token
}

# =============================================================================
# Variables
# =============================================================================

variable "okta_org_name" {
  description = "Okta organization name"
  type        = string
}

variable "okta_base_url" {
  description = "Okta base URL (okta.com, oktapreview.com)"
  type        = string
  default     = "okta.com"
}

variable "okta_api_token" {
  description = "Okta API token"
  type        = string
  sensitive   = true
}

variable "environment" {
  description = "Environment name"
  type        = string
  default     = "migration"
}

# =============================================================================
# Groups - Mirror Keycloak Groups
# =============================================================================

# Administrative Groups
resource "okta_group" "admins" {
  name        = "Cloud-Admins"
  description = "Cloud platform administrators (migrated from Keycloak)"
}

resource "okta_group" "developers" {
  name        = "Developers"
  description = "Application developers (migrated from Keycloak)"
}

resource "okta_group" "devops" {
  name        = "DevOps"
  description = "DevOps engineers (migrated from Keycloak)"
}

# Department Groups
resource "okta_group" "hr_team" {
  name        = "HR-Team"
  description = "Human Resources team"
}

resource "okta_group" "sales" {
  name        = "Sales"
  description = "Sales team"
}

resource "okta_group" "support" {
  name        = "Support"
  description = "Customer support team"
}

# AWS Role Groups (for SAML federation)
resource "okta_group" "aws_admins" {
  name        = "AWS-Admins"
  description = "AWS Administrator access"
}

resource "okta_group" "aws_developers" {
  name        = "AWS-Developers"
  description = "AWS Developer access"
}

resource "okta_group" "aws_readonly" {
  name        = "AWS-ReadOnly"
  description = "AWS Read-only access"
}

# Kubernetes Groups
resource "okta_group" "k8s_admins" {
  name        = "K8s-Admins"
  description = "Kubernetes cluster administrators"
}

resource "okta_group" "k8s_developers" {
  name        = "K8s-Developers"
  description = "Kubernetes developers"
}

# =============================================================================
# Authentication Policies
# =============================================================================

# Global Session Policy
resource "okta_policy_signon" "migration_policy" {
  name            = "Migration Policy"
  status          = "ACTIVE"
  description     = "Authentication policy during migration"
  priority        = 1
  groups_included = ["EVERYONE"]
}

# MFA Policy
resource "okta_policy_mfa" "require_mfa" {
  name            = "Require MFA - All Users"
  status          = "ACTIVE"
  description     = "Enforce MFA for all users"
  priority        = 1
  is_oie          = true
  groups_included = ["EVERYONE"]

  okta_otp = {
    enroll = "REQUIRED"
  }

  okta_verify = {
    enroll = "OPTIONAL"
  }

  webauthn = {
    enroll = "OPTIONAL"
  }
}

# =============================================================================
# OIDC Applications (Wave 1 - Low Risk)
# =============================================================================

# Internal Wiki
resource "okta_app_oauth" "internal_wiki" {
  label                      = "Internal Wiki"
  type                       = "web"
  grant_types                = ["authorization_code", "refresh_token"]
  redirect_uris              = ["https://wiki.internal.example.com/oauth/callback"]
  post_logout_redirect_uris  = ["https://wiki.internal.example.com"]
  response_types             = ["code"]
  token_endpoint_auth_method = "client_secret_basic"

  lifecycle {
    ignore_changes = [groups]
  }
}

resource "okta_app_group_assignments" "wiki_groups" {
  app_id = okta_app_oauth.internal_wiki.id

  group {
    id       = okta_group.developers.id
    priority = 1
  }
}

# Developer Portal
resource "okta_app_oauth" "dev_portal" {
  label                      = "Developer Portal"
  type                       = "browser"
  grant_types                = ["authorization_code", "refresh_token"]
  redirect_uris              = ["https://devportal.internal.example.com/callback"]
  post_logout_redirect_uris  = ["https://devportal.internal.example.com"]
  response_types             = ["code"]
  token_endpoint_auth_method = "none"  # PKCE for SPA
  pkce_required              = true

  lifecycle {
    ignore_changes = [groups]
  }
}

resource "okta_app_group_assignments" "devportal_groups" {
  app_id = okta_app_oauth.dev_portal.id

  group {
    id       = okta_group.developers.id
    priority = 1
  }

  group {
    id       = okta_group.devops.id
    priority = 2
  }
}

# =============================================================================
# SAML Applications (Wave 1)
# =============================================================================

# GitLab
resource "okta_app_saml" "gitlab" {
  label             = "GitLab"
  sso_url           = "https://gitlab.example.com/users/auth/saml/callback"
  recipient         = "https://gitlab.example.com/users/auth/saml/callback"
  destination       = "https://gitlab.example.com/users/auth/saml/callback"
  audience          = "https://gitlab.example.com"
  subject_name_id_template = "$${user.email}"
  subject_name_id_format   = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
  signature_algorithm      = "RSA_SHA256"
  digest_algorithm         = "SHA256"
  honor_force_authn        = true
  authn_context_class_ref  = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

  attribute_statements {
    name      = "email"
    type      = "EXPRESSION"
    values    = ["user.email"]
  }

  attribute_statements {
    name      = "name"
    type      = "EXPRESSION"
    values    = ["user.firstName + ' ' + user.lastName"]
  }

  attribute_statements {
    name      = "groups"
    type      = "GROUP"
    filter_type = "REGEX"
    filter_value = ".*"
  }

  lifecycle {
    ignore_changes = [groups]
  }
}

resource "okta_app_group_assignments" "gitlab_groups" {
  app_id = okta_app_saml.gitlab.id

  group {
    id       = okta_group.developers.id
    priority = 1
  }

  group {
    id       = okta_group.devops.id
    priority = 2
  }
}

# =============================================================================
# AWS SAML Integration (Wave 3 - Critical)
# =============================================================================

resource "okta_app_saml" "aws" {
  label             = "Amazon Web Services"
  preconfigured_app = "amazon_aws"

  app_settings_json = jsonencode({
    "appFilter"           = "okta"
    "awsEnvironmentType"  = "aws.amazon"
    "groupFilter"         = "^aws-(?P<accountid>\\d+)-(?P<role>[\\w\\-]+)$"
    "joinAllRoles"        = false
    "loginURL"            = "https://console.aws.amazon.com/console/home"
    "roleValuePattern"    = "arn:aws:iam::$${accountid}:saml-provider/Okta,arn:aws:iam::$${accountid}:role/$${role}"
    "sessionDuration"     = 3600
    "useGroupMapping"     = true
  })

  lifecycle {
    ignore_changes = [groups]
  }
}

resource "okta_app_group_assignments" "aws_groups" {
  app_id = okta_app_saml.aws.id

  group {
    id       = okta_group.aws_admins.id
    priority = 1
  }

  group {
    id       = okta_group.aws_developers.id
    priority = 2
  }

  group {
    id       = okta_group.aws_readonly.id
    priority = 3
  }
}

# =============================================================================
# Identity Provider (Keycloak Bridge for Gradual Cutover)
# =============================================================================

# Configure Keycloak as Identity Provider for users not yet migrated
resource "okta_idp_saml" "keycloak_bridge" {
  name                      = "Keycloak-Bridge"
  acs_type                  = "INSTANCE"
  sso_url                   = "https://keycloak.example.com/realms/production/protocol/saml"
  sso_binding               = "HTTP-POST"
  sso_destination           = "https://keycloak.example.com/realms/production/protocol/saml"
  issuer                    = "https://keycloak.example.com/realms/production"
  request_signature_scope   = "REQUEST"
  response_signature_scope  = "RESPONSE"
  username_template         = "idpuser.subjectNameId"

  subject_match_type        = "EMAIL"
  subject_match_attribute   = "email"

  # JIT provisioning - create Okta user on first login
  provisioning_action       = "AUTO"
  account_link_action       = "AUTO"
  account_link_group_include = []

  deprovisioned_action      = "NONE"
  suspended_action          = "NONE"

  groups_action             = "ASSIGN"
  groups_assignment         = []

  profile_master            = false
}

# Routing Rule - Route to Keycloak for legacy users
resource "okta_idp_routing_rule" "keycloak_routing" {
  name                  = "Keycloak Legacy Users"
  status                = "ACTIVE"
  priority              = 1
  idp_id                = okta_idp_saml.keycloak_bridge.id
  network_connection    = "ANYWHERE"

  # Route users with @legacy.example.com domain to Keycloak
  # Update this as users are migrated
  user_identifier_type      = "ATTRIBUTE"
  user_identifier_attribute = "email"
  user_identifier_patterns  = ["*@legacy.example.com"]
}

# =============================================================================
# Authorization Server (Custom Claims)
# =============================================================================

resource "okta_auth_server" "migration" {
  name        = "Migration Auth Server"
  description = "Authorization server for migrating applications"
  audiences   = ["api://migration"]
  status      = "ACTIVE"
}

resource "okta_auth_server_scope" "read" {
  auth_server_id   = okta_auth_server.migration.id
  name             = "read"
  description      = "Read access"
  consent          = "IMPLICIT"
  default          = false
  metadata_publish = "ALL_CLIENTS"
}

resource "okta_auth_server_scope" "write" {
  auth_server_id   = okta_auth_server.migration.id
  name             = "write"
  description      = "Write access"
  consent          = "IMPLICIT"
  default          = false
  metadata_publish = "ALL_CLIENTS"
}

resource "okta_auth_server_claim" "groups" {
  auth_server_id    = okta_auth_server.migration.id
  name              = "groups"
  value             = ".*"
  value_type        = "GROUPS"
  claim_type        = "IDENTITY"
  group_filter_type = "REGEX"
}

resource "okta_auth_server_claim" "department" {
  auth_server_id = okta_auth_server.migration.id
  name           = "department"
  value          = "user.department"
  value_type     = "EXPRESSION"
  claim_type     = "IDENTITY"
}

# =============================================================================
# Outputs
# =============================================================================

output "okta_org_url" {
  description = "Okta organization URL"
  value       = "https://${var.okta_org_name}.${var.okta_base_url}"
}

output "groups" {
  description = "Created Okta groups"
  value = {
    admins     = okta_group.admins.id
    developers = okta_group.developers.id
    devops     = okta_group.devops.id
    aws_admins = okta_group.aws_admins.id
  }
}

output "applications" {
  description = "Created Okta applications"
  value = {
    internal_wiki = okta_app_oauth.internal_wiki.id
    dev_portal    = okta_app_oauth.dev_portal.id
    gitlab        = okta_app_saml.gitlab.id
    aws           = okta_app_saml.aws.id
  }
}

output "keycloak_bridge_idp" {
  description = "Keycloak bridge IdP ID"
  value       = okta_idp_saml.keycloak_bridge.id
}

output "auth_server" {
  description = "Custom authorization server"
  value = {
    id       = okta_auth_server.migration.id
    issuer   = okta_auth_server.migration.issuer
    audiences = okta_auth_server.migration.audiences
  }
}
