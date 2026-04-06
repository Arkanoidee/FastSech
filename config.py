from dataclasses import dataclass, field
from typing import List, Optional
import os


@dataclass
class Config:
    THREADS: int = 100
    TIMEOUT: float = 3.0
    RETRIES: int = 2
    DNS_SERVERS: Optional[List[str]] = None
    COMMON_PORTS: List[int] = field(default_factory=lambda: [
        80, 443, 8080, 8443, 8000, 8888, 3000, 5000
    ])
    USER_AGENT: str = "FastSech/1.0"
    
    OLLAMA_HOST: str = field(
        default_factory=lambda: os.getenv("OLLAMA_HOST", "http://localhost:11434")
    )
    OLLAMA_MODEL: str = field(
        default_factory=lambda: os.getenv("OLLAMA_MODEL", "llama3")
    )

    def __post_init__(self):
        if self.DNS_SERVERS is None:
            self.DNS_SERVERS = [
                "8.8.8.8",
                "8.8.4.4",
                "1.1.1.1",
                "1.0.0.1",
                "9.9.9.9",
            ]
