"""Layer 3 compiler IR, AST lint gate, emitter, sandbox runner, and immutable registry.

Hard boundary: No Playwright, LangGraph, FastAPI, MCP, or LLM SDK imports.
"""

from tool_engine.compiler.ast_guard import AstValidationReport, validate_skill_source
from tool_engine.compiler.canary import (
    CanaryCaseOutcome,
    CanaryReport,
    CanaryWitnessProvider,
    WitnessMismatch,
    apply_canary_verdict,
    compare_witness,
    evaluate_invariants,
    run_canary_gate,
)
from tool_engine.compiler.differ import IRProposer, diff_bundles
from tool_engine.compiler.emitter import emit_skill_source
from tool_engine.compiler.healing import (
    CircuitBreakerPolicy,
    CircuitBreakerStatus,
    HealResult,
    PatchProposer,
    SkillCircuitBreaker,
    SnapshotRecord,
    prune_snapshots,
    save_snapshot,
    scrub_snapshot_text,
)
from tool_engine.compiler.ir import (
    FieldExtractor,
    HttpStepIR,
    InvariantSpec,
    ParamSpec,
    SkillIR,
    UiStepIR,
)
from tool_engine.compiler.registry import (
    ActivePointer,
    load_active_skill,
    promote_skill,
    publish_skill,
    record_canary_verdict,
    rollback_skill,
)
from tool_engine.compiler.sandbox import run_skill_in_sandbox

__all__ = [
    "ActivePointer",
    "AstValidationReport",
    "CanaryCaseOutcome",
    "CanaryReport",
    "CanaryWitnessProvider",
    "CircuitBreakerPolicy",
    "CircuitBreakerStatus",
    "FieldExtractor",
    "HealResult",
    "HttpStepIR",
    "IRProposer",
    "InvariantSpec",
    "ParamSpec",
    "PatchProposer",
    "SkillCircuitBreaker",
    "SkillIR",
    "SnapshotRecord",
    "UiStepIR",
    "WitnessMismatch",
    "apply_canary_verdict",
    "compare_witness",
    "diff_bundles",
    "emit_skill_source",
    "evaluate_invariants",
    "load_active_skill",
    "promote_skill",
    "prune_snapshots",
    "publish_skill",
    "record_canary_verdict",
    "rollback_skill",
    "run_canary_gate",
    "run_skill_in_sandbox",
    "save_snapshot",
    "scrub_snapshot_text",
    "validate_skill_source",
]
