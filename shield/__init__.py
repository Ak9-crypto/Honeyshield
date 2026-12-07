"""HoneyShield: honeypot-informed attack prevention (lab prototype)."""
from .config import ShieldConfig
from .engine import Shield, Decision
from .middleware import install

__all__ = ["ShieldConfig", "Shield", "Decision", "install"]
