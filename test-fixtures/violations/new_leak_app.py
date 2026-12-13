"""
New application module containing an un-baselined, active credential leak.
Scanning this file MUST trigger exit code 1 in scan_secrets.py.
"""

# New production API secret leak (Unapproved & Unbaselined)
PROD_PAYMENT_GATEWAY_SECRET = "client_secret = 'live_sec_prod_99887766554433221100aabbccddeeff'"

# New un-baselined auth token
NEW_UNBASELINED_AUTH_TOKEN = "auth_token = 'unbaselined_auth_token_99887766554433221100aabbcc'"

def process_payment(amount: float):
    print(f"Processing payment with key: {PROD_PAYMENT_GATEWAY_SECRET}")
