
# VoiceGuard
### AI Voice Agent Safety & Compliance Verification Framework

VoiceGuard is a safety validation framework designed to detect privacy-related violations in messages processed by AI voice agents.

## Features

- Detects email addresses and Indian phone numbers.
- Detects Aadhaar-like numbers and PAN-format identifiers.
- Detects labelled dates of birth.
- Detects candidate payment card numbers using Luhn validation.
- Redacts detected sensitive information before storing audit logs.
- Maintains safety audit records in SQLite.
- Tracks rule versions and unique event IDs.
- Provides a web dashboard for safety checks, statistics and audit logs.
- Includes automated tests for detection, redaction, API behaviour and concurrent requests.

## Technology Stack

- Python 3.12
- FastAPI
- Pydantic
- SQLite
- HTML, CSS and JavaScript
- Pytest
- Locust

## Project Structure

```text
VoiceGuard/
├── src/
│   ├── main.py
│   ├── safety.py
│   └── database.py
├── static/
│   └── index.html
├── tests/
│   ├── test_api.py
│   └── test_safety.py
├── requirements.txt
├── Dockerfile
├── .dockerignore
├── locustfile.py
├── PERFORMANCE.md
├── README.md
└── SUBMISSION.md
```

## Setup

Python 3.12 is recommended.

```bash
python -m venv venv
```

Activate on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Run the Application

```bash
python -m uvicorn src.main:app --reload
```

Dashboard:

http://127.0.0.1:8000/dashboard

API documentation:

http://127.0.0.1:8000/docs

## Run Tests

```bash
python -m pytest -q
```

## Performance Testing

Start the application, then run:

```bash
locust -f locustfile.py --host http://127.0.0.1:8000
```

Open http://localhost:8089 to configure the load test.

See [PERFORMANCE.md](PERFORMANCE.md) for the recorded local benchmark and limitations.

## Important Limitations

- Detection uses deterministic patterns and heuristics, not a trained AI/ML model.
- Aadhaar and PAN checks are format-based, not official identity verification.
- Phone detection currently targets Indian mobile number formats.
- DOB detection requires a labelled date.
- Luhn validation checks card-number structure, not whether a card is issued or active.
- Production deployment requires authentication, access controls, monitoring and scalable storage.
- The local benchmark does not establish verified capacity for 100,000 daily calls.

## License

Academic project submission.
