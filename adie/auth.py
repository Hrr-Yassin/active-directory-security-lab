from dataclasses import dataclass

from .storage import Binding

CAPABILITIES = {
    "auditor": {"read", "report"},
    "analyst": {"read", "report", "discover", "upload", "assistant"},
    "architect": {"read", "report", "discover", "upload", "assistant", "review", "plan"},
    "operator": {"read", "report", "discover", "assistant", "plan", "execute"},
    "approver": {"read", "report", "assistant", "review", "publish", "approve"},
    "administrator": {"read", "report", "discover", "upload", "assistant", "review", "plan",
                      "execute", "publish", "approve", "integration"},
}


@dataclass(frozen=True)
class Actor:
    binding: Binding
    username: str
    role: str

    def can(self, capability: str) -> bool:
        return capability in CAPABILITIES.get(self.role, ())
