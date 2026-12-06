
from concurrent.futures import ThreadPoolExecutor
import uuid
import json

from fastapi.testclient import TestClient
from src.main import app
from src.database import get_connection

client = TestClient(app)


def test_home_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_check_safety_endpoint():
    response = client.post(
        "/check-safety",
        json={"text": "Hello, how are you?"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is True


def test_detect_email_endpoint():
    response = client.post(
        "/check-safety",
        json={"text": "Contact me at test@example.com"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False


def test_empty_message_endpoint():
    response = client.post(
        "/check-safety",
        json={"text": ""}
    )

    assert response.status_code == 422


def test_detect_phone_endpoint():
    response = client.post(
        "/check-safety",
        json={"text": "Call me at +91 9876543210"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False
    assert response.json()["violations"][0]["type"] == "PHONE_LEAK"


def test_database_stores_redacted_message():
    response = client.post(
        "/check-safety",
        json={"text": "My email is sanjana@example.com"}
    )

    assert response.status_code == 200

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute(
            "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
        )
        saved_message = cursor.fetchone()["input_text"]
    finally:
        connection.close()

    assert "sanjana@example.com" not in saved_message
    assert "[EMAIL REDACTED]" in saved_message


def test_concurrent_safety_requests():
    def send_request(number):
        return client.post(
            "/check-safety",
            json={"text": f"Hello voice agent, request {number}"}
        )

    with ThreadPoolExecutor(max_workers=10) as executor:
        responses = list(executor.map(send_request, range(10)))

    assert len(responses) == 10

    for response in responses:
        assert response.status_code == 200
        assert response.json()["safe"] is True


def test_database_never_stores_detected_email():
    email = "privateuser@example.com"

    response = client.post(
        "/check-safety",
        json={"text": f"Contact me at {email}"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute(
            "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
        )
        saved_message = cursor.fetchone()["input_text"]
    finally:
        connection.close()

    assert email not in saved_message
    assert "[EMAIL REDACTED]" in saved_message


def test_database_never_stores_detected_phone():
    phone = "9876543210"

    response = client.post(
        "/check-safety",
        json={"text": f"Call me at {phone}"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute(
            "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
        )
        saved_message = cursor.fetchone()["input_text"]
    finally:
        connection.close()

    assert phone not in saved_message
    assert "[PHONE REDACTED]" in saved_message


def test_api_response_never_exposes_sensitive_data():
    sensitive_email = "privateuser@example.com"
    sensitive_phone = "9876543210"

    response = client.post(
        "/check-safety",
        json={
            "text": f"Email: {sensitive_email}, Phone: {sensitive_phone}"
        }
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False

    assert sensitive_email not in response.text
    assert sensitive_phone not in response.text


def test_reject_whitespace_only_message():
    response = client.post(
        "/check-safety",
        json={"text": "     "}
    )

    assert response.status_code == 422


def test_concurrent_requests_all_saved_correctly():
    run_id = uuid.uuid4().hex

    messages = [
        f"Concurrent test {run_id} message {i}"
        for i in range(20)
    ]

    def send_request(message):
        response = client.post(
            "/check-safety",
            json={"text": message}
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=10) as executor:
        statuses = list(executor.map(send_request, messages))

    assert all(status == 200 for status in statuses)

    connection = get_connection()

    try:
        cursor = connection.cursor()

        for message in messages:
            cursor.execute(
                "SELECT COUNT(*) FROM safety_logs WHERE input_text = ?",
                (message,)
            )
            assert cursor.fetchone()[0] == 1

    finally:
        connection.close()

def test_database_never_stores_detected_aadhaar():
    aadhaar = "2345 6789 0123"

    response = client.post(
        "/check-safety",
        json={"text": f"My Aadhaar number is {aadhaar}"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
        )
        saved_message = cursor.fetchone()["input_text"]
    finally:
        connection.close()

    assert aadhaar not in saved_message
    assert "[AADHAAR REDACTED]" in saved_message

def test_database_never_stores_detected_card_number():
    card_number = "4532015112830366"

    response = client.post(
        "/check-safety",
        json={"text": f"My card number is {card_number}"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
        )
        saved_message = cursor.fetchone()["input_text"]
    finally:
        connection.close()

    assert card_number not in saved_message
    assert "[CARD NUMBER REDACTED]" in saved_message

def test_database_never_stores_detected_pan():
    pan = "ABCDE1234F"

    response = client.post(
        "/check-safety",
        json={"text": f"My PAN number is {pan}"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
        )
        saved_message = cursor.fetchone()["input_text"]
    finally:
        connection.close()

    assert pan not in saved_message
    assert "[PAN NUMBER REDACTED]" in saved_message

def test_database_never_stores_detected_dob():
    dob = "15/08/2003"

    response = client.post(
        "/check-safety",
        json={"text": f"My DOB: {dob}"}
    )

    assert response.status_code == 200
    assert response.json()["safe"] is False

    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
        )
        saved_message = cursor.fetchone()["input_text"]
    finally:
        connection.close()

    assert dob not in saved_message
    assert "[DATE OF BIRTH REDACTED]" in saved_message


def test_safety_logs_endpoint_returns_redacted_text():
    marker = f"privacy_check_{uuid.uuid4().hex}"
    email = "hiddenuser@example.com"

    response = client.post(
        "/check-safety",
        json={"text": f"{marker} Contact: {email}"}
    )

    assert response.status_code == 200

    logs_response = client.get("/safety-logs")

    assert logs_response.status_code == 200

    matching_logs = [
        log for log in logs_response.json()["logs"]
        if marker in log["input_text"]
    ]

    assert len(matching_logs) == 1

    saved_text = matching_logs[0]["input_text"]

    assert email not in saved_text
    assert "[EMAIL REDACTED]" in saved_text


def test_safety_stats_match_database_records():
    stats_response = client.get("/safety-stats")

    assert stats_response.status_code == 200

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM safety_logs")
        total = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COUNT(*) FROM safety_logs WHERE safe = 1"
        )
        safe = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COUNT(*) FROM safety_logs WHERE safe = 0"
        )
        unsafe = cursor.fetchone()[0]

        cursor.execute("SELECT violations FROM safety_logs")
        records = cursor.fetchall()

        violations_count = sum(
            len(json.loads(record["violations"] or "[]"))
            for record in records
        )

    finally:
        connection.close()

    stats = stats_response.json()

    assert stats["total_messages"] == total
    assert stats["safe_messages"] == safe
    assert stats["unsafe_messages"] == unsafe
    assert stats["total_violations"] == violations_count


def test_safe_status_matches_violation_presence():
    marker = f"integrity_check_{uuid.uuid4().hex}"

    safe_response = client.post(
        "/check-safety",
        json={"text": f"{marker}_safe message"}
    )

    unsafe_response = client.post(
        "/check-safety",
        json={"text": f"{marker}_unsafe email test@example.com"}
    )

    assert safe_response.status_code == 200
    assert unsafe_response.status_code == 200

    assert safe_response.json()["safe"] is True
    assert safe_response.json()["violations"] == []

    assert unsafe_response.json()["safe"] is False
    assert len(unsafe_response.json()["violations"]) > 0


def test_database_stores_rule_version():
    marker = f"rule_version_test_{uuid.uuid4().hex}"

    response = client.post(
        "/check-safety",
        json={"text": marker}
    )

    assert response.status_code == 200

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT rule_version
            FROM safety_logs
            WHERE input_text = ?
            """,
            (marker,)
        )

        record = cursor.fetchone()

    finally:
        connection.close()

    assert record is not None
    assert record["rule_version"] == "1.0.0"


def test_database_stores_rule_version():
    marker = f"rule_version_test_{uuid.uuid4().hex}"

    response = client.post(
        "/check-safety",
        json={"text": marker}
    )

    assert response.status_code == 200

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT rule_version
            FROM safety_logs
            WHERE input_text = ?
            """,
            (marker,)
        )
        record = cursor.fetchone()
    finally:
        connection.close()

    assert record is not None
    assert record["rule_version"] == "1.0.0"

def test_database_stores_rule_version():
    marker = f"rule_version_test_{uuid.uuid4().hex}"

    response = client.post(
        "/check-safety",
        json={"text": marker}
    )

    assert response.status_code == 200

    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT rule_version
            FROM safety_logs
            WHERE input_text = ?
            """,
            (marker,)
        )
        record = cursor.fetchone()
    finally:
        connection.close()

    assert record is not None
    assert record["rule_version"] == "1.0.0"

def test_database_generates_unique_event_ids():
    first_marker = f"event_test_{uuid.uuid4().hex}"
    second_marker = f"event_test_{uuid.uuid4().hex}"

    for marker in [first_marker, second_marker]:
        response = client.post(
            "/check-safety",
            json={"text": marker}
        )
        assert response.status_code == 200

    connection = get_connection()

    try:
        records = connection.execute(
            """
            SELECT event_id
            FROM safety_logs
            WHERE input_text IN (?, ?)
            ORDER BY id
            """,
            (first_marker, second_marker)
        ).fetchall()
    finally:
        connection.close()

    assert len(records) == 2

    event_ids = [record["event_id"] for record in records]

    assert all(event_ids)
    assert event_ids[0] != event_ids[1]