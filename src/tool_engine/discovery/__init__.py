"""Layer 2 discovery utilities: trace models, lazy recorder, and bounded gap explorer.

Hard boundary: No MCP, FastAPI, or compiler imports in this package.
Importing ``tool_engine.discovery`` or ``tool_engine.discovery.models`` does not
import Playwright or LangGraph; recorder and gap-explorer helpers load lazily.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from tool_engine.discovery.models import (
    DemoBundle,
    DemoConfirmation,
    DemoStepSpec,
    ParameterLabel,
)

if TYPE_CHECKING:
    from tool_engine.discovery.gap_explorer import (
        ActionOutcome,
        BlockedActionAudit,
        ExplorerBudget,
        ExplorerDriver,
        GapExplorationReport,
        GapPlanner,
        ObservedAction,
        PageObservation,
        PlannerProposal,
        fence_untrusted_text,
        run_gap_explorer,
    )
    from tool_engine.discovery.recorder import (
        denoise_events,
        load_demo_bundle,
        record_demo_bundle,
        save_demo_bundle,
    )

_RECORDER_EXPORTS = frozenset(
    {
        "denoise_events",
        "load_demo_bundle",
        "record_demo_bundle",
        "save_demo_bundle",
    }
)

_EXPLORER_EXPORTS = frozenset(
    {
        "ActionOutcome",
        "BlockedActionAudit",
        "ExplorerBudget",
        "ExplorerDriver",
        "GapExplorationReport",
        "GapPlanner",
        "ObservedAction",
        "PageObservation",
        "PlannerProposal",
        "fence_untrusted_text",
        "run_gap_explorer",
    }
)


def __getattr__(name: str) -> object:
    if name in _RECORDER_EXPORTS:
        from tool_engine.discovery import recorder

        return getattr(recorder, name)
    if name in _EXPLORER_EXPORTS:
        from tool_engine.discovery import gap_explorer

        return getattr(gap_explorer, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ActionOutcome",
    "BlockedActionAudit",
    "DemoBundle",
    "DemoConfirmation",
    "DemoStepSpec",
    "ExplorerBudget",
    "ExplorerDriver",
    "GapExplorationReport",
    "GapPlanner",
    "ObservedAction",
    "PageObservation",
    "ParameterLabel",
    "PlannerProposal",
    "denoise_events",
    "fence_untrusted_text",
    "load_demo_bundle",
    "record_demo_bundle",
    "run_gap_explorer",
    "save_demo_bundle",
]
