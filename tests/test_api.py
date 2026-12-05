from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient
from src.main import app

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

    from src.database import get_connection

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT input_text FROM safety_logs ORDER BY id DESC LIMIT 1"
    )

    saved_message = cursor.fetchone()["input_text"]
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
