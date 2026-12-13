"""
Legacy application module with known/accepted historical mock credentials.
These findings are documented in baseline.json as accepted technical debt.
"""

# Legacy read-only service token (tracked in JIRA-SEC-1042)
LEGACY_SERVICE_API_KEY = "api_key = 'sec_live_98a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3'"

# Legacy staging test credentials (tracked in JIRA-SEC-1088)
AWS_STAGING_ACCESS_KEY = "aws_access_key_id = 'AKIAIOSFODNN7EXAMPLE'"
AWS_STAGING_SECRET_KEY = "aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"

def get_legacy_client():
    return {
        "api_key": LEGACY_SERVICE_API_KEY,
        "aws_key": AWS_STAGING_ACCESS_KEY,
    }
