# Okta Global Access (OGA) Configuration
# Phase 5: Zero-Trust Network Access Implementation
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
  type = string
}

variable "okta_base_url" {
  type    = string
  default = "okta.com"
}

variable "okta_api_token" {
  type      = string
  sensitive = true
}

variable "environment" {
  type    = string
  default = "production"
}

# =============================================================================
# Network Zones for Zero-Trust
# =============================================================================

# Corporate Network Zone
resource "okta_network_zone" "corporate" {
  name     = "Corporate Network"
  type     = "IP"
  status   = "ACTIVE"
  usage    = "POLICY"

  # Define corporate IP ranges
  gateways = [
    "10.0.0.0/8",       # Internal corporate
    "192.168.0.0/16",   # Office networks
    "203.0.113.0/24"    # Public corporate IPs
  ]
}

# VPN Zone (Legacy - to be deprecated)
resource "okta_network_zone" "legacy_vpn" {
  name     = "Legacy VPN"
  type     = "IP"
  status   = "ACTIVE"
  usage    = "POLICY"

  gateways = [
    "198.51.100.0/24"   # VPN exit IPs
  ]
}

# Blocked Zone (Known bad IPs)
resource "okta_network_zone" "blocked" {
  name     = "Blocked Networks"
  type     = "IP"
  status   = "ACTIVE"
  usage    = "BLOCKLIST"

  # Example blocked ranges - update with threat intel
  gateways = [
    "192.0.2.0/24"      # Example block
  ]
}

# Dynamic Zone based on Okta's threat intelligence
resource "okta_network_zone" "dynamic_threat" {
  name     = "Dynamic Threat Zone"
  type     = "DYNAMIC"
  status   = "ACTIVE"
  usage    = "BLOCKLIST"

  # Block based on Okta ThreatInsight
  dynamic_locations_exclude = []
  asns                      = []

  # Enable proxy detection
  proxy_type = "Any"
}

# =============================================================================
# Device Trust Policies
# =============================================================================

# Authenticator enrollment policy for device trust
resource "okta_policy_mfa" "device_trust" {
  name            = "Device Trust Policy"
  status          = "ACTIVE"
  description     = "Require device trust for sensitive applications"
  priority        = 2
  is_oie          = true
  groups_included = ["EVERYONE"]

  # Require Okta Verify with device registration
  okta_verify = {
    enroll = "REQUIRED"
  }

  # Allow platform authenticators (Windows Hello, Touch ID)
  webauthn = {
    enroll = "OPTIONAL"
  }
}

# =============================================================================
# Authentication Policies (Zero Trust)
# =============================================================================

# High Security Policy - Critical Applications
resource "okta_policy_signon" "high_security" {
  name            = "High Security - Critical Apps"
  status          = "ACTIVE"
  description     = "Zero-trust policy for critical applications"
  priority        = 1
  groups_included = ["EVERYONE"]
}

resource "okta_policy_rule_signon" "high_security_trusted_device" {
  name           = "Trusted Device - Step-up MFA"
  policy_id      = okta_policy_signon.high_security.id
  status         = "ACTIVE"
  priority       = 1

  # Device conditions
  risc_level      = "ANY"
  behaviors       = []

  # Network conditions
  network_connection = "ZONE"
  network_includes   = [okta_network_zone.corporate.id]

  # Access requirements
  access                     = "ALLOW"
  mfa_required               = true
  mfa_prompt                 = "ALWAYS"
  session_idle               = 60    # 1 hour
  session_lifetime           = 480   # 8 hours
  session_persistent         = false
  primary_factor             = "PASSWORD_IDP_ANY_FACTOR"
}

resource "okta_policy_rule_signon" "high_security_untrusted_network" {
  name           = "Untrusted Network - Strict MFA"
  policy_id      = okta_policy_signon.high_security.id
  status         = "ACTIVE"
  priority       = 2

  # Any network not in trusted zones
  network_connection = "ZONE"
  network_excludes   = [
    okta_network_zone.corporate.id,
    okta_network_zone.legacy_vpn.id
  ]

  # Stricter access requirements
  access                     = "ALLOW"
  mfa_required               = true
  mfa_prompt                 = "ALWAYS"
  session_idle               = 30    # 30 minutes
  session_lifetime           = 120   # 2 hours
  session_persistent         = false
  primary_factor             = "PASSWORD_IDP_ANY_FACTOR"

  # Additional step-up authentication
  factor_sequence {
    primary_criteria_factor_type = "token:hotp"
    primary_criteria_provider    = "OKTA"
  }
}

resource "okta_policy_rule_signon" "high_security_blocked" {
  name           = "Blocked Networks - Deny"
  policy_id      = okta_policy_signon.high_security.id
  status         = "ACTIVE"
  priority       = 3

  network_connection = "ZONE"
  network_includes   = [okta_network_zone.blocked.id]

  access = "DENY"
}

# Standard Security Policy
resource "okta_policy_signon" "standard_security" {
  name            = "Standard Security"
  status          = "ACTIVE"
  description     = "Default policy for standard applications"
  priority        = 2
  groups_included = ["EVERYONE"]
}

resource "okta_policy_rule_signon" "standard_default" {
  name           = "Standard - MFA Required"
  policy_id      = okta_policy_signon.standard_security.id
  status         = "ACTIVE"
  priority       = 1

  network_connection = "ANYWHERE"

  access                     = "ALLOW"
  mfa_required               = true
  mfa_prompt                 = "SESSION"
  session_idle               = 120   # 2 hours
  session_lifetime           = 480   # 8 hours
  session_persistent         = true
  primary_factor             = "PASSWORD_IDP_ANY_FACTOR"
}

# =============================================================================
# Behavior Detection (Anomaly Detection)
# =============================================================================

resource "okta_behavior" "new_geo" {
  name           = "New Geo Location"
  type           = "ANOMALOUS_LOCATION"
  status         = "ACTIVE"
  location_granularity_type = "COUNTRY"
  radius_from_location      = 20
}

resource "okta_behavior" "new_device" {
  name   = "New Device"
  type   = "ANOMALOUS_DEVICE"
  status = "ACTIVE"
}

resource "okta_behavior" "new_ip" {
  name   = "New IP Address"
  type   = "ANOMALOUS_IP"
  status = "ACTIVE"
}

resource "okta_behavior" "velocity" {
  name   = "Velocity Anomaly"
  type   = "VELOCITY"
  status = "ACTIVE"
  velocity = 805  # 500 miles/hour threshold for impossible travel
}

# =============================================================================
# Application Access Policies (OGA Style)
# =============================================================================

# Admin Console - Highest Security
resource "okta_app_signon_policy" "admin_console_policy" {
  name        = "Admin Console Access Policy"
  description = "Zero-trust access for admin console"
}

resource "okta_app_signon_policy_rule" "admin_console_rule" {
  policy_id                   = okta_app_signon_policy.admin_console_policy.id
  name                        = "Admin - Device Trust + MFA"
  status                      = "ACTIVE"
  priority                    = 1

  # Require managed device
  device_is_managed           = true
  device_is_registered        = true

  # Require specific platform
  platform_include {
    type    = "DESKTOP"
    os_type = "WINDOWS"
  }
  platform_include {
    type    = "DESKTOP"
    os_type = "MACOS"
  }

  # Network restriction
  network_connection          = "ZONE"
  network_includes            = [okta_network_zone.corporate.id]

  # Authentication requirements
  access                      = "ALLOW"
  factor_mode                 = "2FA"
  type                        = "ASSURANCE"
  re_authentication_frequency = "PT1H"  # Re-auth every hour

  constraints {
    knowledge {
      types          = ["password"]
      reauthenticate_in = "PT1H"
    }
    possession {
      device_bound             = "REQUIRED"
      hardware_protection      = "REQUIRED"
      phishing_resistant       = "REQUIRED"
    }
  }
}

# Standard App Policy
resource "okta_app_signon_policy" "standard_app_policy" {
  name        = "Standard Application Policy"
  description = "Standard access policy for business apps"
}

resource "okta_app_signon_policy_rule" "standard_app_rule" {
  policy_id                   = okta_app_signon_policy.standard_app_policy.id
  name                        = "Standard - MFA Required"
  status                      = "ACTIVE"
  priority                    = 1

  # Any registered device
  device_is_registered        = true

  # Any network
  network_connection          = "ANYWHERE"

  # Authentication requirements
  access                      = "ALLOW"
  factor_mode                 = "2FA"
  type                        = "ASSURANCE"
  re_authentication_frequency = "PT8H"

  constraints {
    knowledge {
      types = ["password"]
    }
    possession {
      device_bound = "OPTIONAL"
    }
  }
}

# =============================================================================
# ThreatInsight Configuration
# =============================================================================

resource "okta_threat_insight_settings" "settings" {
  action           = "block"
  network_excludes = [okta_network_zone.corporate.id]
}

# =============================================================================
# Outputs
# =============================================================================

output "network_zones" {
  description = "Created network zones"
  value = {
    corporate = okta_network_zone.corporate.id
    legacy_vpn = okta_network_zone.legacy_vpn.id
    blocked = okta_network_zone.blocked.id
  }
}

output "policies" {
  description = "Created policies"
  value = {
    high_security     = okta_policy_signon.high_security.id
    standard_security = okta_policy_signon.standard_security.id
    device_trust      = okta_policy_mfa.device_trust.id
  }
}

output "app_policies" {
  description = "Application sign-on policies"
  value = {
    admin_console = okta_app_signon_policy.admin_console_policy.id
    standard_app  = okta_app_signon_policy.standard_app_policy.id
  }
}

output "behaviors" {
  description = "Behavior detection rules"
  value = {
    new_geo    = okta_behavior.new_geo.id
    new_device = okta_behavior.new_device.id
    new_ip     = okta_behavior.new_ip.id
    velocity   = okta_behavior.velocity.id
  }
}
