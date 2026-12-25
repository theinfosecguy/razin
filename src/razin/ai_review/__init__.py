"""Optional review of skills by a hosted language model.

Nothing in this package runs, and nothing leaves the machine, unless the user
selects a provider. Results never change the findings of the static scan.
"""

from __future__ import annotations

from .providers import PROVIDERS
from .service import review_workspace

__all__ = ["PROVIDERS", "review_workspace"]
