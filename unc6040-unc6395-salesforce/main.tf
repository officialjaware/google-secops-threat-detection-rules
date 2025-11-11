# Rule 1: UNC6040 Suspicious Salesforce Setup Access
resource "google_chronicle_rule" "unc6040_salesforce_setup_access" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule unc6040_salesforce_setup_access {
      meta:
        author = "Security Team"
        description = "Detects suspicious access to Salesforce setup/connect pages associated with UNC6040"
        severity = "HIGH"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_HTTP"
        $e.principal.ip in %unc6040_ip_addresses
        $e.target.url in regex %salesforce_malicious_urls
        
      outcome:
        $risk_score = 85
        $source_ip = array($e.principal.ip)
        $target_url = array($e.target.url)
        $user_agent = array($e.network.http.user_agent)
        
      condition:
        $e
    }
  EOT
}

resource "google_chronicle_rule_deployment" "unc6040_salesforce_setup_access_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.unc6040_salesforce_setup_access.name), length(split("/", google_chronicle_rule.unc6040_salesforce_setup_access.name)) - 1)
  enabled       = true
  alerting      = true
  archived      = false
  run_frequency = "LIVE"
}

# Rule 2: UNC6395 Suspicious User-Agent Activity
resource "google_chronicle_rule" "unc6395_suspicious_user_agents" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule unc6395_suspicious_user_agents {
      meta:
        author = "Security Team"
        description = "Detects UNC6395 characteristic user-agent strings accessing Salesforce"
        severity = "HIGH"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_HTTP"
        $e.network.http.user_agent in %unc6395_user_agents
        re.regex($e.target.hostname, `.*salesforce\.com`)
        
      outcome:
        $risk_score = 80
        $source_ip = array($e.principal.ip)
        $user_agent = array($e.network.http.user_agent)
        $target_hostname = array($e.target.hostname)
        
      condition:
        $e
    }
  EOT
}

resource "google_chronicle_rule_deployment" "unc6395_suspicious_user_agents_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.unc6395_suspicious_user_agents.name), length(split("/", google_chronicle_rule.unc6395_suspicious_user_agents.name)) - 1)
  enabled       = true
  alerting      = true
  archived      = false
  run_frequency = "LIVE"
}

# Rule 3: Bulk Salesforce API Data Exfiltration
resource "google_chronicle_rule" "salesforce_bulk_api_exfiltration" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule salesforce_bulk_api_exfiltration {
      meta:
        author = "Security Team"
        description = "Detects potential bulk data exfiltration via Salesforce APIs"
        severity = "MEDIUM"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_HTTP"
        re.regex($e.target.hostname, `.*salesforce\.com`)
        $e.target.url in regex %salesforce_api_endpoints
        $e.network.sent_bytes > 1000000
        $source_ip = $e.principal.ip
        
      match:
        $source_ip over 10m
        
      outcome:
        $risk_score = 70
        $total_bytes = sum($e.network.sent_bytes)
        $request_count = count($e.metadata.id)
        $api_endpoints = array_distinct($e.target.url)
        
      condition:
        #e >= 5
    }
  EOT
}

resource "google_chronicle_rule_deployment" "salesforce_bulk_api_exfiltration_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.salesforce_bulk_api_exfiltration.name), length(split("/", google_chronicle_rule.salesforce_bulk_api_exfiltration.name)) - 1)
  enabled       = true
  alerting      = true
  archived      = false
  run_frequency = "HOURLY"
}

# Rule 4: Suspicious OAuth Token Activity
resource "google_chronicle_rule" "suspicious_oauth_salesforce_activity" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule suspicious_oauth_salesforce_activity {
      meta:
        author = "Security Team"
        description = "Detects suspicious OAuth token usage against Salesforce platforms"
        severity = "MEDIUM"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_HTTP"
        re.regex($e.target.hostname, `.*salesforce\.com`)
        re.regex($e.target.url, `.*oauth2.*`)
        ($e.principal.ip in %unc6040_ip_addresses or $e.principal.ip in %unc6395_ip_addresses)
        
      outcome:
        $risk_score = 75
        $source_ip = array($e.principal.ip)
        $oauth_endpoint = array($e.target.url)
        $user_agent = array($e.network.http.user_agent)
        
      condition:
        $e
    }
  EOT
}

resource "google_chronicle_rule_deployment" "suspicious_oauth_salesforce_activity_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.suspicious_oauth_salesforce_activity.name), length(split("/", google_chronicle_rule.suspicious_oauth_salesforce_activity.name)) - 1)
  enabled       = true
  alerting      = true
  archived      = false
  run_frequency = "LIVE"
}

# Rule 5: UNC6040/UNC6395 IP Communication Pattern
resource "google_chronicle_rule" "unc_groups_communication_pattern" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule unc_groups_communication_pattern {
      meta:
        author = "Security Team"
        description = "Detects communication patterns from known UNC6040/UNC6395 IP addresses"
        severity = "HIGH"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_CONNECTION"
        ($e.principal.ip in %unc6040_ip_addresses or $e.principal.ip in %unc6395_ip_addresses)
        $source_ip = $e.principal.ip
        $target_ip = $e.target.ip
        
      match:
        $source_ip over 1h
        
      outcome:
        $risk_score = 90
        $connection_count = count($e.metadata.id)
        $target_ips = array_distinct($e.target.ip)
        $target_ports = array_distinct($e.target.port)
        
      condition:
        $e
    }
  EOT
}

resource "google_chronicle_rule_deployment" "unc_groups_communication_pattern_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.unc_groups_communication_pattern.name), length(split("/", google_chronicle_rule.unc_groups_communication_pattern.name)) - 1)
  enabled       = true
  alerting      = true
  archived      = false
  run_frequency = "HOURLY"
}

# Rule 6: Salesforce Data Loader Abuse Detection
resource "google_chronicle_rule" "salesforce_data_loader_abuse" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule salesforce_data_loader_abuse {
      meta:
        author = "Security Team"
        description = "Detects potential abuse of Salesforce Data Loader application"
        severity = "MEDIUM"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_HTTP"
        re.regex($e.target.hostname, `.*salesforce\.com`)
        (re.regex($e.network.http.user_agent, `.*DataLoader.*`) or
         re.regex($e.target.url, `.*dataloader.*`) or
         strings.contains(strings.to_lower($e.network.http.user_agent), "data loader"))
        
      outcome:
        $risk_score = 65
        $source_ip = array($e.principal.ip)
        $user_agent = array($e.network.http.user_agent)
        $request_url = array($e.target.url)
        
      condition:
        $e
    }
  EOT
}

resource "google_chronicle_rule_deployment" "salesforce_data_loader_abuse_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.salesforce_data_loader_abuse.name), length(split("/", google_chronicle_rule.salesforce_data_loader_abuse.name)) - 1)
  enabled       = true
  alerting      = false  # Set to false initially to monitor for false positives
  archived      = false
  run_frequency = "HOURLY"
}

# Rule 7: High-Risk Salesforce Connect App Authorization
resource "google_chronicle_rule" "high_risk_salesforce_connect_app" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule high_risk_salesforce_connect_app {
      meta:
        author = "Security Team"
        description = "Detects high-risk Salesforce connected app authorization attempts"
        severity = "HIGH"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_HTTP"
        re.regex($e.target.url, `.*login\.salesforce\.com\/setup\/connect.*`)
        ($e.principal.ip in %unc6040_ip_addresses or 
         $e.principal.ip in %unc6395_ip_addresses or
         $e.network.http.user_agent in %unc6395_user_agents)
        
      outcome:
        $risk_score = 95
        $source_ip = array($e.principal.ip)
        $connect_url = array($e.target.url)
        $user_agent = array($e.network.http.user_agent)
        $risk_entity_to_score = array($e.principal.ip)
        
      condition:
        $e
    }
  EOT
}

resource "google_chronicle_rule_deployment" "high_risk_salesforce_connect_app_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.high_risk_salesforce_connect_app.name), length(split("/", google_chronicle_rule.high_risk_salesforce_connect_app.name)) - 1)
  enabled       = true
  alerting      = true
  archived      = false
  run_frequency = "LIVE"
}

# Rule 8: Drift Application OAuth Token Compromise
resource "google_chronicle_rule" "drift_oauth_token_compromise" {
  location = var.chronicle_location
  instance = var.chronicle_instance
  project  = var.project_id
  
  text = <<-EOT
    rule drift_oauth_token_compromise {
      meta:
        author = "Security Team"
        description = "Detects potential compromise of Drift application OAuth tokens"
        severity = "HIGH"
        reference = "FBI FLASH-20250912-001"
        
      events:
        $e.metadata.event_type = "NETWORK_HTTP"
        re.regex($e.target.hostname, `.*salesforce\.com`)
        (re.regex($e.network.http.user_agent, `.*drift.*`) nocase or
         re.regex($e.target.url, `.*drift.*`) nocase)
        ($e.principal.ip in %unc6395_ip_addresses or
         $e.network.http.user_agent in %unc6395_user_agents)
        
      outcome:
        $risk_score = 85
        $source_ip = array($e.principal.ip)
        $user_agent = array($e.network.http.user_agent)
        $target_url = array($e.target.url)
        
      condition:
        $e
    }
  EOT
}

resource "google_chronicle_rule_deployment" "drift_oauth_token_compromise_deployment" {
  location      = var.chronicle_location
  instance      = var.chronicle_instance
  project       = var.project_id
  rule          = element(split("/", google_chronicle_rule.drift_oauth_token_compromise.name), length(split("/", google_chronicle_rule.drift_oauth_token_compromise.name)) - 1)
  enabled       = true
  alerting      = true
  archived      = false
  run_frequency = "LIVE"
}