# UNC6040/UNC6395 Salesforce Attack Detection Rules

Google SecOps YARA-L 2.0 detection rules for cyber criminal groups UNC6040 and UNC6395 targeting Salesforce instances, based on FBI FLASH-20250912-001.

## Overview

This repository contains production-ready Google SecOps YARA-L detection rules and reference lists designed to detect the tactics, techniques, and procedures (TTPs) used by UNC6040 and UNC6395 threat actors in their campaigns against Salesforce platforms.

**Threat Actor Summary:**
- **UNC6040**: Uses voice phishing (vishing) to trick employees into authorizing malicious OAuth applications
- **UNC6395**: Exploited compromised OAuth tokens from Salesloft Drift application to access Salesforce instances

## Repository Structure

```
├── rules/
│   ├── unc6040_malicious_connected_app.yaral
│   ├── unc6040_ioc_communication.yaral
│   ├── unc6395_user_agent_detection.yaral
│   ├── salesforce_bulk_api_exfiltration.yaral
│   ├── unc6040_vishing_indicators.yaral
│   ├── salesforce_oauth_abuse.yaral
│   ├── anomalous_salesforce_auth.yaral
│   └── salesforce_data_loader_abuse.yaral
├── reference_lists/
│   ├── unc6040_malicious_ips.txt
│   ├── unc6395_malicious_ips.txt
│   ├── malicious_domains.txt
│   ├── malicious_urls.txt
│   ├── unc6395_user_agents.txt
│   └── suspicious_api_endpoints.txt
└── deployment/
    └── terraform/
        ├── main.tf
        ├── variables.tf
        ├── outputs.tf
        └── terraform.tfvars.example
```

## Detection Coverage

### Attack Lifecycle Coverage
- **Initial Access**: Vishing campaign detection, malicious app authorization
- **Persistence**: OAuth token abuse, authentication anomalies
- **Command and Control**: IOC-based detection of known infrastructure
- **Exfiltration**: Bulk API usage, Data Loader abuse patterns

### MITRE ATT&CK Mapping
- **T1566.004** - Phishing: Spearphishing via Service
- **T1078.004** - Valid Accounts: Cloud Accounts  
- **T1528** - Steal Application Access Token
- **T1071.001** - Application Layer Protocol: Web Protocols
- **T1041** - Exfiltration Over C2 Channel

## Quick Start

### Prerequisites
- Google SecOps access with rule deployment permissions
- Terraform >= 1.0 installed
- Google Cloud Project with Google SecOps enabled
- Service account with Google SecOps API permissions

### Deployment Method

#### Terraform Deployment (Recommended)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/your-org/unc6040-unc6395-detection-rules.git
   cd unc6040-unc6395-detection-rules
   ```

2. **Configure authentication:**
   ```bash
   # Set up application default credentials
   gcloud auth application-default login
   
   # Or use service account key file
   export GOOGLE_APPLICATION_CREDENTIALS="path/to/service-account-key.json"
   ```

3. **Initialize Terraform:**
   ```bash
   cd deployment/terraform
   terraform init
   ```

4. **Plan deployment (testing mode):**
   ```bash
   terraform plan -var="project_id=your-project-id" -var="alert_only_mode=true"
   ```

5. **Deploy for testing:**
   ```bash
   terraform apply -var="project_id=your-project-id" -var="alert_only_mode=true"
   ```

6. **Deploy for production (after testing):**
   ```bash
   terraform apply -var="project_id=your-project-id" -var="rule_state=ENABLED"
   ```

## Rule Descriptions

| Rule Name | Severity | Description | Risk Score |
|-----------|----------|-------------|------------|
| `unc6040_malicious_salesforce_connected_app` | High | Detects UNC6040 malicious connected app authorization | 85 |
| `unc6040_ioc_communication` | Critical | Communication with known UNC6040 infrastructure | 95 |
| `unc6395_suspicious_user_agents` | High | UNC6395 characteristic user-agent strings | 80 |
| `salesforce_bulk_api_data_exfiltration` | High | Suspicious bulk API queries indicating data theft | 75 |
| `unc6040_vishing_campaign_indicators` | Medium | Potential vishing campaign infrastructure | 60 |
| `salesforce_oauth_token_abuse` | High | OAuth token abuse patterns | 70 |
| `anomalous_salesforce_authentication_patterns` | Medium | Unusual authentication patterns | 65 |
| `salesforce_data_loader_abuse` | High | Abuse of Salesforce Data Loader application | 80 |

## Reference Lists

### IOC Coverage
- **107 Malicious IP Addresses**: 87 UNC6040 IPs, 20 UNC6395 IPs
- **Malicious Domains**: Patterns for victim-specific infrastructure
- **Suspicious URLs**: Known malicious endpoints and patterns
- **User-Agent Strings**: UNC6395 tool signatures
- **API Endpoints**: Commonly abused Salesforce API patterns

### Reference List Details
- `unc6040_malicious_ips`: 87 IP addresses (CIDR format)
- `unc6395_malicious_ips`: 20 IP addresses (CIDR format)
- `malicious_domains`: Domain patterns (REGEX format)
- `malicious_urls`: URL patterns (REGEX format)
- `unc6395_user_agents`: User-agent strings (STRING format)
- `suspicious_api_endpoints`: API endpoint patterns (REGEX format)

## Deployment Recommendations

### Phase 1: Testing (1-2 weeks)

```bash
# Deploy in testing mode with reduced thresholds
cd deployment/terraform
terraform apply -var="project_id=your-project" -var="alert_only_mode=true"
```

### Phase 2: Baseline Establishment
- Monitor alert volume and false positive rates
- Document legitimate activities that trigger alerts
- Identify necessary exclusions

### Phase 3: Tuning

```bash
# Update variables in terraform.tfvars and apply
cd deployment/terraform
terraform apply -var-file="production.tfvars"
```

### Phase 4: Production

```bash
# Deploy in production mode
cd deployment/terraform
terraform apply -var="project_id=your-project" -var="rule_state=ENABLED"
```

### Advanced Deployment Options

#### Terraform Variables:
```bash
# Custom variables file
cd deployment/terraform
cat > terraform.tfvars << EOF
project_id = "your-chronicle-project"
region = "us-central1"
rule_state = "ENABLED"
alert_only_mode = false
reference_list_path = "../../reference_lists"
EOF

terraform apply -var-file="terraform.tfvars"
```

#### Environment-Specific Deployments:
```bash
# Development environment
cd deployment/terraform
terraform workspace select dev
terraform apply -var="alert_only_mode=true" -var="rule_state=ENABLED"

# Production environment
terraform workspace select prod
terraform apply -var="alert_only_mode=false" -var="rule_state=ENABLED"
```

## Tuning Guidelines

### Common False Positives

**Salesforce Data Loader Legitimate Usage**
- Mitigation: Exclude known admin IP ranges
- Alternative: Time-based exclusions for maintenance windows

**OAuth Application Development**
- Mitigation: Exclude development environments
- Alternative: Separate thresholds for dev vs. production

**Bulk API Business Intelligence**
- Mitigation: Baseline BI tool behavior
- Alternative: User context exclusions for service accounts

### Environment-Specific Tuning

**High-Volume Environments**
- Increase API request thresholds (15-20 requests vs. 10)
- Implement dynamic time-based thresholds
- Consider user context filtering

**Low-Activity Environments**
- Lower thresholds may be appropriate (7-8 requests)
- Shorter correlation windows (3 minutes vs. 5)
- More aggressive IOC alerting

## Performance Considerations

### Query Optimization
- Rules use indexed UDM fields for optimal performance
- Reference lists are optimized for Google SecOps' query engine
- Correlation windows are sized to balance detection speed with performance

### Scaling Recommendations
- Monitor memory usage during peak traffic
- Consider rule scheduling for large environments
- Implement alert volume monitoring

## Maintenance

### Regular Updates
- **Weekly**: Review new IOCs from threat intelligence feeds
- **Monthly**: Analyze false positive trends and tune thresholds
- **Quarterly**: Review rule effectiveness and update coverage

### Reference List Management

```bash
# Update reference list files and apply changes
cd deployment/terraform
terraform apply -var="project_id=your-project"

# Target specific reference lists
terraform apply -target="google_chronicle_reference_list.reference_lists[\"unc6040_malicious_ips\"]"
```

### Rule Version Control
- Tag releases with version numbers
- Maintain changelog for rule modifications
- Test rule changes in development environment first

## Testing

### Validation

```bash
# Validate Terraform configuration
cd deployment/terraform
terraform validate

# Plan deployment to see changes
terraform plan -var="project_id=your-project"

# Format Terraform files
terraform fmt
```

### Test Data
The `tests/` directory contains sample events that should trigger each rule for validation purposes.

## Support and Contributing

### Bug Reports
Please report issues using GitHub Issues with:
- Rule name and version
- Sample event data (sanitized)
- Expected vs. actual behavior
- Environment details (Chronicle version, etc.)

### Contributing
1. Fork the repository
2. Create a feature branch
3. Test changes thoroughly
4. Submit a pull request with detailed description

### Security
For security-related issues, please email security@your-org.com instead of creating public issues.

## Alternative Deployment Methods

While this repository uses Terraform as the primary deployment method, the Google SecOps rules can also be deployed using:

- **Google SecOps API directly**: Custom scripts using the Google SecOps REST API
- **Google Cloud Console**: Manual rule creation through the Google SecOps UI
- **CI/CD Integration**: Automated deployment through GitHub Actions or similar platforms

For organizations requiring alternative deployment methods, the YARA-L rule files in the `rules/` directory and reference list files in `reference_lists/` can be used with any Google SecOps-compatible deployment tooling.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Disclaimer

These detection rules are provided "as is" without warranty. Organizations should test thoroughly in their specific environments and tune according to their operational requirements and risk tolerance.

## References

- [FBI FLASH-20250912-001](https://www.ic3.gov/Media/News/2025/250912.pdf)
- [Google SecOps Documentation](https://cloud.google.com/chronicle/docs)
- [YARA-L 2.0 Language Guide](https://cloud.google.com/chronicle/docs/detection/yara-l-2-0-overview)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)

## Changelog

### v1.0.0 (2025-09-15)
- Initial release
- 8 detection rules covering full attack lifecycle
- 6 reference lists with 107+ IOCs
- Complete deployment and tuning documentation

---

**Threat Intelligence Source:** FBI FLASH-20250912-001 - Cyber Criminal Groups UNC6040 and UNC6395 Compromising Salesforce Instances for Data Theft and Extortion