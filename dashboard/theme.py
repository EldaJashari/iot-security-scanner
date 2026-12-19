"""Small, scoped presentation helpers for the Streamlit SOC dashboard."""

from html import escape

import streamlit as st

COLORS = {
    "background": "#0B0F19",
    "surface": "#111827",
    "border": "#1F2937",
    "text": "#F9FAFB",
    "muted": "#9CA3AF",
    "accent": "#3B82F6",
    "critical": "#EF4444",
    "medium": "#F59E0B",
    "low": "#64748B",
    "pass": "#10B981",
    "unknown": "#6B7280",
}

_ACCENTS = {
    "neutral": COLORS["accent"],
    "high": COLORS["critical"],
    "fail": COLORS["critical"],
    "medium": COLORS["medium"],
    "low": COLORS["low"],
    "pass": COLORS["pass"],
    "unknown": COLORS["unknown"],
}

_CSS = """
<style>
[data-testid="stAppViewContainer"] .main .block-container {
    max-width: 1380px;
    padding-top: 1.35rem;
    padding-bottom: 2rem;
}
[data-testid="stHeader"] {
    background: #0B0F19;
}
[data-testid="stSidebar"] {
    border-right: 1px solid #1F2937;
}
[data-testid="stSidebar"] .block-container {
    padding-top: 1.35rem;
}
[data-testid="stSidebar"] h1 {
    color: #F9FAFB;
    font-size: 1.12rem;
    line-height: 1.35;
    margin-bottom: 0.15rem;
}
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] {
    color: #9CA3AF;
}
[data-testid="stRadio"] [role="radiogroup"] {
    gap: 0.18rem;
}
[data-testid="stRadio"] [role="radiogroup"] > label {
    box-sizing: border-box;
    width: 100%;
    margin: 0;
    padding: 0.55rem 0.72rem;
    border: 1px solid transparent;
    border-left: 2px solid transparent;
    border-radius: 0.45rem;
    color: #9CA3AF;
}
[data-testid="stRadio"] [role="radiogroup"] > label > div:first-child {
    display: none;
}
[data-testid="stRadio"] [role="radiogroup"] > label:has(input:checked) {
    color: #F9FAFB;
    background: #1B2637;
    border-color: #1F2937;
    border-left-color: #3B82F6;
}
[data-testid="stRadio"] [role="radiogroup"] > label:not(:has(input:checked)):hover {
    color: #F9FAFB;
    background: #172033;
}
[data-testid="stRadio"] [role="radiogroup"] > label p {
    margin: 0;
    color: inherit;
    font-size: 0.9rem;
}
[data-testid="stBaseButton-primary"] {
    min-height: 2.6rem;
    border-radius: 0.45rem;
    font-weight: 600;
    color: #0B0F19;
    background: #3B82F6;
}
[data-testid="stBaseButton-primary"] p,
[data-testid="stBaseButton-primary"] span {
    color: #0B0F19;
}
.soc-kpi {
    min-height: 5.15rem;
    box-sizing: border-box;
    padding: 0.72rem 0.9rem;
    background: #111827;
    border: 1px solid #1F2937;
    border-left: 3px solid var(--soc-accent);
    border-radius: 0.55rem;
}
.soc-kpi-label {
    margin-bottom: 0.35rem;
    color: var(--soc-label-color, #9CA3AF);
    font-size: 0.72rem;
    font-weight: 650;
    letter-spacing: 0.045em;
    line-height: 1.2;
    text-transform: uppercase;
}
.soc-kpi-value {
    color: #F9FAFB;
    font-size: 1.7rem;
    font-variant-numeric: tabular-nums;
    font-weight: 650;
    line-height: 1.15;
}
[data-testid="stDataFrame"] {
    overflow: hidden;
    border: 1px solid #1F2937;
    border-radius: 0.5rem;
}
[data-testid="stExpander"] details {
    border-color: #1F2937;
    border-radius: 0.45rem;
    background: #111827;
}
[data-testid="stAlert"] {
    border-radius: 0.45rem;
}
h1, h2, h3, h4 {
    color: #F9FAFB;
    letter-spacing: -0.015em;
}
h1 { font-size: 1.85rem; }
h2 { font-size: 1.25rem; }
h3, h4 { font-size: 1.05rem; }
[data-testid="stCaptionContainer"] {
    color: #9CA3AF;
}
</style>
"""


def apply_theme() -> None:
    """Apply only layout, card, navigation, and table refinements.

    Streamlit's native ``.streamlit/config.toml`` theme remains responsible
    for the application, widget, chart, and dataframe color foundations.
    """
    st.markdown(_CSS, unsafe_allow_html=True)


def metric_card(label, value, tone="neutral") -> str:
    """Return a compact, escaped KPI card with a semantic accent."""
    accent = _ACCENTS.get(tone, _ACCENTS["neutral"])
    label_color = accent if tone in ("high", "fail", "medium", "pass") else COLORS["muted"]
    return (
        f'<div class="soc-kpi" style="--soc-accent:{accent};--soc-label-color:{label_color}">'
        f'<div class="soc-kpi-label">{escape(str(label))}</div>'
        f'<div class="soc-kpi-value">{escape(str(value))}</div>'
        "</div>"
    )
