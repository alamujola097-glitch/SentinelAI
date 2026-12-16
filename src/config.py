APP_NAME = "SentinelAI"
VERSION = "0.1.0"

# Brute-force detection settings
MAX_FAILED_LOGINS = 5
FAILED_LOGIN_WINDOW_MINUTES = 10

# Application settings
LOG_LEVEL = "INFO"

# SOC Incident SLA Response Targets (in hours)
SLA_RESPONSE_TARGETS = {
    "HIGH": 1,
    "MEDIUM": 4,
    "LOW": 24,
}

# SLA warning threshold (percentage of response time used)
SLA_WARNING_THRESHOLD = 0.75