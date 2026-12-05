
from locust import HttpUser, task, between


class VoiceGuardUser(HttpUser):
    wait_time = between(1, 2)

    @task
    def check_safety(self):
        self.client.post(
            "/check-safety",
            json={"text": "Hello voice agent, how can I help you?"}
        )
