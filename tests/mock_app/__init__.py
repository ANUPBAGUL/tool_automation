"""Deterministic local mock target web app for CI, discovery, and drift testing."""

from tests.mock_app.app import create_mock_app
from tests.mock_app.data import (
    COMPANIES,
    AuthMode,
    CompanyRecord,
    DriftMode,
    FinancialMetrics,
    ReportingMode,
)
from tests.mock_app.server import running_mock_server

__all__ = [
    "COMPANIES",
    "AuthMode",
    "CompanyRecord",
    "DriftMode",
    "FinancialMetrics",
    "ReportingMode",
    "create_mock_app",
    "running_mock_server",
]
