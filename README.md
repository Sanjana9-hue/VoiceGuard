# VoiceGuard
### AI Voice Agent Safety & Compliance Verification Framework

VoiceGuard is a safety verification system designed to detect privacy leaks in messages handled by AI voice agents.

## Features

- Detects email address leaks.
- Detects Indian mobile number leaks.
- Identifies unsafe messages.
- Redacts sensitive information before storing messages.
- Stores safety logs in an SQLite database.
- Provides APIs to view safety logs and statistics.
- Includes automated tests using Pytest.
- Supports load testing using Locust.

## Technology Stack

- Python 3.12
- FastAPI
- SQLite
- Pydantic
- Pytest
- Locust

## Project Structure

```text
VoiceGuard/
├── src/
│   ├── __init__.py
│   ├── main.py
│   ├── safety.py
│   └── database.py
├── tests/
│   ├── test_safety.py
│   └── test_api.py
├── locustfile.py
├── requirements.txt
├── PERFORMANCE.md
└── README.md