import re

EMAIL_PATTERN = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'

PHONE_PATTERN = r'(?<!\d)(?:\+91[- ]?)?[6-9]\d{4}[- ]?\d{5}(?!\d)'

AADHAAR_PATTERN = r'(?<!\d)[2-9]\d{3}[- ]?\d{4}[- ]?\d{4}(?!\d)'

CARD_PATTERN = r'(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)'

PAN_PATTERN = r'\b[A-Z]{5}[0-9]{4}[A-Z]\b'

DOB_PATTERN = r'\b(?:DOB|Date of Birth)\s*[:=-]\s*\d{2}[-/]\d{2}[-/]\d{4}\b'


def is_valid_card_number(number: str):
    digits = re.sub(r"\D", "", number)

    if not 13 <= len(digits) <= 19:
        return False

    total = 0
    reverse_digits = digits[::-1]

    for index, digit in enumerate(reverse_digits):
        value = int(digit)

        if index % 2 == 1:
            value *= 2

            if value > 9:
                value -= 9

        total += value

    return total % 10 == 0

def check_privacy_leak(text: str):
    violations = []

    if re.search(PAN_PATTERN, text):
        violations.append({
            "type": "PAN_NUMBER_LEAK",
            "severity": "HIGH",
            "message": "A possible PAN number was detected."
        })

    if re.search(DOB_PATTERN, text, re.IGNORECASE):
        violations.append({
            "type": "DOB_LEAK",
            "severity": "HIGH",
            "message": "A possible date of birth was detected."
        })

    if any(
    is_valid_card_number(match.group())
    for match in re.finditer(CARD_PATTERN, text)
):
        violations.append({
            "type": "CARD_NUMBER_LEAK",
            "severity": "HIGH",
            "message": "A possible payment card number was detected."
        })
    
    if re.search(AADHAAR_PATTERN, text):
        violations.append({
            "type": "AADHAAR_LIKE_NUMBER",
            "severity": "HIGH",
            "message": "A possible Aadhaar-like number was detected."
        })

    if re.search(EMAIL_PATTERN, text):
        violations.append({
            "type": "EMAIL_LEAK",
            "severity": "HIGH",
            "message": "An email address was detected."
        })

    if re.search(PHONE_PATTERN, text):
        violations.append({
            "type": "PHONE_LEAK",
            "severity": "HIGH",
            "message": "A possible phone number was detected."
        })

    return {
        "safe": len(violations) == 0,
        "violations": violations
    }


def redact_sensitive_data(text: str):
    text = re.sub(
        PAN_PATTERN,
        "[PAN NUMBER REDACTED]",
        text
    )

    text = re.sub(
        DOB_PATTERN,
        "[DATE OF BIRTH REDACTED]",
        text,
        flags=re.IGNORECASE
    )
        
    text = re.sub(
        EMAIL_PATTERN,
        "[EMAIL REDACTED]",
        text
    )

    text = re.sub(
        PHONE_PATTERN,
        "[PHONE REDACTED]",
        text
    )

    text = re.sub(
        AADHAAR_PATTERN,
        "[AADHAAR REDACTED]",
        text
    )

    text = re.sub(
        CARD_PATTERN,
        "[CARD NUMBER REDACTED]",
        text
    )

    return text

def test_detect_aadhaar_like_number():
    text = "My Aadhaar number is 2345 6789 0123"

    result = check_privacy_leak(text)

    assert result["safe"] is False
    assert result["violations"][0]["type"] == "AADHAAR_LIKE_NUMBER"