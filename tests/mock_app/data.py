"""Deterministic synthetic company dataset for multi-sample parameterization."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ReportingMode = Literal["consolidated", "standalone"]
DriftMode = Literal[
    "v1",
    "renamed_control",
    "column_swap",
    "layout_variant",
    "api_schema_change",
]
AuthMode = Literal["ok", "expired"]


class FinancialMetrics(BaseModel):
    """Consistent synthetic financial metrics for a single reporting mode."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    price: float = Field(gt=0)
    eps: float = Field(gt=0)
    shares_cr: float = Field(gt=0)
    pe_ratio: float = Field(gt=0)
    market_cap_cr: float = Field(gt=0)
    roe_pct: float
    dividend_yield_pct: float | None = None
    debt_to_equity: float | None = None
    net_interest_margin_pct: float | None = None


class CompanyRecord(BaseModel):
    """Company entity with consolidated and standalone views."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ticker: str
    name: str
    sector: Literal["IT", "Banking"]
    is_bank: bool
    consolidated: FinancialMetrics
    standalone: FinancialMetrics
    peers: tuple[str, ...]


def _build_metrics(
    *,
    price: float,
    eps: float,
    shares_cr: float,
    roe_pct: float,
    dividend_yield_pct: float | None,
    debt_to_equity: float | None = None,
    net_interest_margin_pct: float | None = None,
) -> FinancialMetrics:
    return FinancialMetrics(
        price=price,
        eps=eps,
        shares_cr=shares_cr,
        pe_ratio=round(price / eps, 2),
        market_cap_cr=round(price * shares_cr, 2),
        roe_pct=roe_pct,
        dividend_yield_pct=dividend_yield_pct,
        debt_to_equity=debt_to_equity,
        net_interest_margin_pct=net_interest_margin_pct,
    )


COMPANIES: dict[str, CompanyRecord] = {
    "TCS": CompanyRecord(
        ticker="TCS",
        name="Tata Mock Consultancy Services",
        sector="IT",
        is_bank=False,
        consolidated=_build_metrics(
            price=4000.0,
            eps=137.93,
            shares_cr=361.8,
            roe_pct=51.2,
            dividend_yield_pct=1.42,
            debt_to_equity=0.09,
        ),
        standalone=_build_metrics(
            price=4000.0,
            eps=129.03,
            shares_cr=361.8,
            roe_pct=48.7,
            dividend_yield_pct=1.42,
            debt_to_equity=0.04,
        ),
        peers=("INFY", "WIPRO_MOCK"),
    ),
    "INFY": CompanyRecord(
        ticker="INFY",
        name="Infosys Mock Technologies",
        sector="IT",
        is_bank=False,
        consolidated=_build_metrics(
            price=1800.0,
            eps=66.67,
            shares_cr=415.2,
            roe_pct=31.8,
            dividend_yield_pct=2.15,
            debt_to_equity=0.11,
        ),
        standalone=_build_metrics(
            price=1800.0,
            eps=62.5,
            shares_cr=415.2,
            roe_pct=29.4,
            dividend_yield_pct=2.15,
            debt_to_equity=0.08,
        ),
        peers=("TCS", "HCL_MOCK"),
    ),
    "HDFCBANK": CompanyRecord(
        ticker="HDFCBANK",
        name="HDFC Mock Bank",
        sector="Banking",
        is_bank=True,
        consolidated=_build_metrics(
            price=1650.0,
            eps=86.84,
            shares_cr=760.1,
            roe_pct=16.4,
            dividend_yield_pct=1.18,
            debt_to_equity=None,  # Banks omit manufacturing D/E ratio.
            net_interest_margin_pct=3.47,
        ),
        standalone=_build_metrics(
            price=1650.0,
            eps=82.5,
            shares_cr=760.1,
            roe_pct=15.9,
            dividend_yield_pct=1.18,
            debt_to_equity=None,
            net_interest_margin_pct=3.42,
        ),
        peers=("ICICI_MOCK", "AXIS_MOCK"),
    ),
}
