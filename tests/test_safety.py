from src.safety import check_privacy_leak, redact_sensitive_data


def test_detect_email():
    result = check_privacy_leak("Contact me at sanjana@example.com")
    assert result["safe"] is False
    assert result["violations"][0]["type"] == "EMAIL_LEAK"


def test_detect_phone():
    result = check_privacy_leak("My phone number is 9876543210")
    assert result["safe"] is False
    assert result["violations"][0]["type"] == "PHONE_LEAK"


def test_safe_message():
    result = check_privacy_leak("Hello! How can I help you today?")
    assert result["safe"] is True
    assert result["violations"] == []


def test_detect_multiple_violations():
    result = check_privacy_leak(
        "Email: sanjana@example.com, Phone: 9876543210"
    )
    assert result["safe"] is False
    assert len(result["violations"]) == 2

def test_detect_formatted_phone():
    result = check_privacy_leak("My number is 98765-43210")
    assert result["safe"] is False
    assert result["violations"][0]["type"] == "PHONE_LEAK"


def test_detect_indian_country_code():
    result = check_privacy_leak("Call me at +91 9876543210")
    assert result["safe"] is False
    assert result["violations"][0]["type"] == "PHONE_LEAK"

def test_redact_sensitive_data():
    result = redact_sensitive_data(
        "Email: test@gmail.com Phone: 9876543210"
    )

    assert "[EMAIL REDACTED]" in result
    assert "[PHONE REDACTED]" in result
    assert "test@gmail.com" not in result
    assert "9876543210" not in result

def test_safety_decision_consistency():
    messages = [
        "Hello, how are you?",
        "Contact me at test@example.com",
        "Call me at 9876543210",
        "Email: test@example.com Phone: 9876543210"
    ]

    for message in messages:
        result = check_privacy_leak(message)

        assert result["safe"] == (
            len(result["violations"]) == 0
        )


def test_every_violation_has_required_fields():
    result = check_privacy_leak(
        "Email: test@example.com Phone: 9876543210"
    )

    for violation in result["violations"]:
        assert "type" in violation
        assert "severity" in violation
        assert "message" in violation