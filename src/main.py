
import json
from pathlib import Path
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager

from fastapi import FastAPI
from pydantic import BaseModel, Field, field_validator

from src.database import get_connection, save_safety_log, create_table
from src.safety import check_privacy_leak, redact_sensitive_data


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_table()
    yield


app = FastAPI(
    title="VoiceGuard",
    description="AI Voice Agent Safety & Compliance Verification Framework",
    version="1.0.0",
    lifespan=lifespan
)
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app.mount(
    "/static",
    StaticFiles(directory=STATIC_DIR),
    name="static"
)


@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC_DIR / "index.html")


class SafetyRequest(BaseModel):
    text: str = Field(..., min_length=1)

    @field_validator("text")
    @classmethod
    def validate_text(cls, value):
        if not value.strip():
            raise ValueError("Message cannot contain only spaces")
        return value


@app.get("/")
def home():
    return {
        "project": "VoiceGuard",
        "status": "running",
        "message": "AI Voice Agent Safety System is ready!"
    }


@app.post("/check-safety")
def check_safety(request: SafetyRequest):
    result = check_privacy_leak(request.text)

    redacted_text = redact_sensitive_data(request.text)

    save_safety_log(
        redacted_text,
        result["safe"],
        result["violations"]
    )

    return result


@app.get("/safety-logs")
def get_safety_logs():
    connection = get_connection()

    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT * FROM safety_logs ORDER BY id DESC"
        )

        logs = [dict(row) for row in cursor.fetchall()]

        return {
            "total_logs": len(logs),
            "logs": logs
        }

    finally:
        connection.close()


@app.get("/safety-stats")
def get_safety_stats():
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM safety_logs")
        total_logs = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COUNT(*) FROM safety_logs WHERE safe = 1"
        )
        safe_logs = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COUNT(*) FROM safety_logs WHERE safe = 0"
        )
        unsafe_logs = cursor.fetchone()[0]

        cursor.execute("SELECT violations FROM safety_logs")
        records = cursor.fetchall()

        total_violations = sum(
            len(json.loads(record["violations"] or "[]"))
            for record in records
        )

        return {
            "total_messages": total_logs,
            "safe_messages": safe_logs,
            "unsafe_messages": unsafe_logs,
            "total_violations": total_violations
        }

    finally:
        connection.close()
