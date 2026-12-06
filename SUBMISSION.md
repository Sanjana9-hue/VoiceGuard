
# VoiceGuard — Challenge Submission

**Problem Number:** Problem 4  
**Problem Title:** AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Suryadevara Sanjana  
**Institution:** VIT-AP University  
**Registration Number:** 23BCE9184  
**GitHub Repository:** https://github.com/Sanjana9-hue/VoiceGuard  
**Commit SHA:** cf83acc44c7d33070734252ac3b7d85b36e528f0

## 1. Problem Definition

AI voice agents process large volumes of user conversations and may unintentionally expose personal or sensitive information. VoiceGuard addresses this risk by validating messages, identifying privacy-related violations, redacting detected sensitive data, and maintaining an auditable record of safety checks.

## 2. Solution Approach and Use Case

VoiceGuard provides a REST API and web dashboard for checking messages before they are processed or retained by a voice-agent workflow.

The system detects email addresses, Indian mobile numbers, Aadhaar-like numbers, PAN-format identifiers, labelled dates of birth, and candidate payment card numbers. It uses pattern-based checks and Luhn validation for candidate card numbers.

Detected sensitive information is redacted before database storage. The API returns the safety status and violation details without returning the original message.

## 3. UI Design

A responsive HTML, CSS and JavaScript dashboard provides:
- A message safety checker.
- Safe and unsafe message statistics.
- Total violation count.
- Recent audit logs containing redacted messages.
- A refresh option for audit records.

The dashboard communicates with the FastAPI backend through REST endpoints.

## 4. System Architecture and Technical Approach

The application uses Python, FastAPI, Pydantic, SQLite and a static web dashboard.

The safety module performs deterministic pattern-based detection and redaction. The API validates incoming requests and coordinates safety checks. SQLite stores redacted audit records with timestamps, rule versions and unique event IDs.

The application exposes `/check-safety`, `/safety-logs` and `/safety-stats` endpoints. The dashboard is available at `/dashboard`.

## 5. Invariants, Concurrency and Edge Conditions

The implementation and tests verify:
- Empty and whitespace-only messages are rejected.
- The safety status matches the presence of detected violations.
- Detected sensitive information is redacted before database storage.
- API responses do not expose the original sensitive message.
- Audit records include rule versions and unique event IDs.
- Concurrent requests are saved correctly.
- Invalid card candidates failing Luhn validation are not treated as valid card numbers.
- Each audit record receives a unique event ID to support traceability.

SQLite transactions, a connection timeout and WAL journal mode support concurrent access.

## 6. Empirical Benchmarks and Performance Metrics

The automated test suite completed with **44 passed tests**.

A local Locust test recorded:
- Requests: 538
- Throughput: 6.5 requests/second
- Average response time: 16.93 ms
- 95th percentile: 27 ms
- 99th percentile: 44 ms
- Failures: 0

These measurements represent a small local test, not a verified 100,000-call-per-day production deployment.

## 7. Trade-Off Analysis and Scalability Limits

Deterministic rules provide predictable and fast checks without requiring external AI services. However, pattern-based detection can produce false positives and miss unusual formats.

The current implementation uses SQLite and has not been validated under production-scale distributed traffic. A production deployment would require authenticated access, centralized scalable storage, monitoring, rate limiting and distributed load testing.

The current implementation does not include a trained machine-learning model or a live voice-processing pipeline.The recorded benchmark was conducted on a local development environment and does not establish production throughput or latency under distributed concurrent workloads.

## 8. AI Assistance Audit Log

AI assistance was used during development for code suggestions, test-case design, debugging and documentation.

One initial suggested approach used broad card-number pattern matching for redaction. Testing showed that this could redact invalid card-number candidates. The logic was corrected to apply Luhn validation before card-number detection and redaction. A regression test using an invalid Luhn number was added.

All generated suggestions were reviewed, executed and tested before being retained in the project.
