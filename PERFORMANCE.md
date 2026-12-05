
# VoiceGuard Performance Test Results

## Test Configuration
- Tool: Locust 2.32.4
- Simulated users: 10
- Target endpoint: POST /check-safety
- Host: http://127.0.0.1:8000

## Performance Metrics

| Metric | Result |
|---|---:|
| Total Requests | 538 |
| Failed Requests | 0 |
| Failure Rate | 0% |
| Requests Per Second | 6.5 |
| Average Response Time | 16.93 ms |
| Median Response Time | 15 ms |
| 95th Percentile | 27 ms |
| 99th Percentile | 44 ms |
| Minimum Response Time | 11 ms |
| Maximum Response Time | 90 ms |

## Observation

The application successfully processed 538 requests
with 10 simulated users during this local test.
No request failures were recorded.

## Limitation

This is an initial local-machine benchmark.
It does not establish that the application can
handle 100,000 calls per day. Larger load tests
and production-scale infrastructure evaluation
are required.
