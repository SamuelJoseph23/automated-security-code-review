"""Example hardcoded secrets (for scanner verification only; dummy non-live tokens)."""

import os

AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890"
DB_PASSWORD = "SuperSecretProdPassword!99"

# Safe pattern
SAFE_API_KEY = os.getenv("API_KEY")
