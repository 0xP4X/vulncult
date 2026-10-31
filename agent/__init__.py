"""
Autonomous Verification Agent Package
=====================================

This package contains the agent that performs actual verification
in the lab environment - not text generation.
"""

from .verification_agent import (
    VerificationAgent,
    VerificationPlan,
    AgentStep,
    StepStatus,
    verify_finding_in_lab,
)

__all__ = [
    "VerificationAgent",
    "VerificationPlan",
    "AgentStep",
    "StepStatus",
    "verify_finding_in_lab",
]