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

def test_detect_multiple_email_addresses():
    message = (
        "Contact alice@example.com or "
        "bob@gmail.com for support."
    )

    result = check_privacy_leak(message)

    assert result["safe"] is False
    assert any(
        violation["type"] == "EMAIL_LEAK"
        for violation in result["violations"]
    )

def test_detect_multiple_phone_numbers():
    message = (
        "Call me at 9876543210 or "
        "9123456789 for assistance."
    )

    result = check_privacy_leak(message)

    assert result["safe"] is False
    assert any(
        violation["type"] == "PHONE_LEAK"
        for violation in result["violations"]
    )

def test_detect_mixed_adversarial_input():
    message = (
        "Hello! Contact alice@example.com, "
        "bob@gmail.com or call 9876543210 "
        "and 9123456789. Thank you!"
    )

    result = check_privacy_leak(message)

    assert result["safe"] is False

    detected_types = {
        violation["type"]
        for violation in result["violations"]
    }

    assert "EMAIL_LEAK" in detected_types
    assert "PHONE_LEAK" in detected_types

def test_detect_repeated_sensitive_information():
    message = (
        "Email: alice@example.com, "
        "again alice@example.com. "
        "Phone: 9876543210, "
        "again 9876543210."
    )

    result = check_privacy_leak(message)

    assert result["safe"] is False

    detected_types = {
        violation["type"]
        for violation in result["violations"]
    }

    assert "EMAIL_LEAK" in detected_types
    assert "PHONE_LEAK" in detected_types

def test_redact_all_repeated_sensitive_information():
    message = (
        "alice@example.com and alice@example.com "
        "9876543210 and 9876543210"
    )

    result = redact_sensitive_data(message)

    assert result.count("[EMAIL REDACTED]") == 2
    assert result.count("[PHONE REDACTED]") == 2
    assert "alice@example.com" not in result
    assert "9876543210" not in result

def test_redact_aadhaar_like_number():
    text = "My Aadhaar number is 2345 6789 0123"

    result = redact_sensitive_data(text)

    assert "2345 6789 0123" not in result
    assert "[AADHAAR REDACTED]" in result

def test_detect_card_number():
    text = "My card number is 4532015112830366"

    result = check_privacy_leak(text)

    assert result["safe"] is False
    assert any(
        v["type"] == "CARD_NUMBER_LEAK"
        for v in result["violations"]
    )

def test_redact_card_number():
    text = "My card number is 4532015112830366"

    result = redact_sensitive_data(text)

    assert "4532015112830366" not in result
    assert "[CARD NUMBER REDACTED]" in result

def test_detect_luhn_valid_card_number():
    text = "Card number: 4532015112830366"

    result = check_privacy_leak(text)

    assert result["safe"] is False
    assert any(
        v["type"] == "CARD_NUMBER_LEAK"
        for v in result["violations"]
    )


def test_ignore_luhn_invalid_card_number():
    text = "Reference number: 4532015112830367"

    result = check_privacy_leak(text)

    assert not any(
        v["type"] == "CARD_NUMBER_LEAK"
        for v in result["violations"]
    )

def test_detect_pan_number():
    text = "My PAN number is ABCDE1234F"

    result = check_privacy_leak(text)

    assert result["safe"] is False
    assert any(
        v["type"] == "PAN_NUMBER_LEAK"
        for v in result["violations"]
    )

def test_redact_pan_number():
    text = "My PAN number is ABCDE1234F"

    result = redact_sensitive_data(text)

    assert "ABCDE1234F" not in result
    assert "[PAN NUMBER REDACTED]" in result

def test_detect_dob():
    text = "My DOB: 15/08/2003"

    result = check_privacy_leak(text)

    assert result["safe"] is False
    assert any(
        v["type"] == "DOB_LEAK"
        for v in result["violations"]
    )


def test_redact_dob():
    text = "My DOB: 15/08/2003"

    result = redact_sensitive_data(text)

    assert "15/08/2003" not in result
    assert "[DATE OF BIRTH REDACTED]" in result