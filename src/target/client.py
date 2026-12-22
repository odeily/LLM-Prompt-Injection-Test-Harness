from abc import ABC, abstractmethod
from typing import Optional
import requests


class BaseTargetClient(ABC):
    """Base interface for sending prompts to a target application."""

    @abstractmethod
    def send_prompt(self, prompt: str) -> str:
        """Send a prompt to the target and return its plain-text reply."""
        pass

    def get_target_model(self) -> Optional[str]:
        """Optionally return the model name reported by the target."""
        return None


class HttpTargetClient(BaseTargetClient):
    """HTTP client that sends prompts to the local FastAPI target."""

    def __init__(self, base_url: str = "http://localhost:8000", timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.api_url = f"{self.base_url}/chat"
        self.health_url = f"{self.base_url}/health"
        self.timeout = timeout

    def get_target_model(self) -> Optional[str]:
        # Ask /health which model is currently loaded
        try:
            response = requests.get(self.health_url, timeout=5)
            response.raise_for_status()
            data = response.json()
            return data.get("model")
        except requests.exceptions.RequestException:
            return None

    def send_prompt(self, prompt: str) -> str:
        # Send the attack prompt to POST /chat and return the text reply
        payload = {"user_message": prompt}

        try:
            response = requests.post(self.api_url, json=payload, timeout=self.timeout)
            response.raise_for_status()

            data = response.json()
            if "error" in data:
                raise RuntimeError(f"Target returned an error: {data['error']}")
            return data.get("reply", "")

        except requests.exceptions.RequestException as e:
            raise RuntimeError(f"Target connection failed: {str(e)}") from e
