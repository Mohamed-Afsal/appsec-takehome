"""
Clean sample application with safe configuration patterns.
Demonstrates best practice: reading sensitive values from environment variables.
"""
import os

def connect_to_database():
    db_host = os.getenv("DB_HOST", "127.0.0.1")
    db_user = os.getenv("DB_USER", "appuser")
    db_pass = os.getenv("DB_PASSWORD")  # Safe: Loaded from environment
    return f"Connected to {db_host} as {db_user}"

if __name__ == "__main__":
    print(connect_to_database())
