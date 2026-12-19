"""Supported extension contracts. Admission and Registry are operator-only."""
from guardian.core.registry import Admission, Agent, Availability, Manifest, Registry, descriptor

__all__ = ["Admission", "Agent", "Availability", "Manifest", "Registry", "descriptor"]
