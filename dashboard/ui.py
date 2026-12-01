"""Reusable dark-theme UI components for the MicroSOC Streamlit dashboard."""

import html

import streamlit as st

_SEVERITY_STYLES: dict[str, tuple[str, str, str]] = {
    "critical": ("#FCA5A5", "rgba(239, 68, 68, 0.16)", "rgba(239, 68, 68, 0.45)"),
    "high": ("#FDBA74", "rgba(249, 115, 22, 0.16)", "rgba(249, 115, 22, 0.45)"),
    "medium": ("#FDE047", "rgba(234, 179, 8, 0.14)", "rgba(234, 179, 8, 0.42)"),
    "low": ("#7DD3FC", "rgba(56, 189, 248, 0.14)", "rgba(56, 189, 248, 0.40)"),
}

_STATUS_STYLES: dict[str, tuple[str, str, str]] = {
    "approved": ("#6EE7B7", "rgba(16, 185, 129, 0.16)", "rgba(16, 185, 129, 0.42)"),
    "simulated_executed": ("#6EE7B7", "rgba(16, 185, 129, 0.16)", "rgba(16, 185, 129, 0.42)"),
    "completed": ("#6EE7B7", "rgba(16, 185, 129, 0.16)", "rgba(16, 185, 129, 0.42)"),
    "awaiting_approval": ("#FDE047", "rgba(234, 179, 8, 0.15)", "rgba(234, 179, 8, 0.45)"),
    "pending": ("#FDE047", "rgba(234, 179, 8, 0.15)", "rgba(234, 179, 8, 0.45)"),
    "rejected": ("#FCA5A5", "rgba(239, 68, 68, 0.16)", "rgba(239, 68, 68, 0.45)"),
    "rejected_by_analyst": ("#FCA5A5", "rgba(239, 68, 68, 0.16)", "rgba(239, 68, 68, 0.45)"),
    "error": ("#FCA5A5", "rgba(239, 68, 68, 0.16)", "rgba(239, 68, 68, 0.45)"),
    "failed": ("#FCA5A5", "rgba(239, 68, 68, 0.16)", "rgba(239, 68, 68, 0.45)"),
    "no_action_needed": ("#93C5FD", "rgba(59, 130, 246, 0.15)", "rgba(59, 130, 246, 0.40)"),
    "simulated_only": ("#7DD3FC", "rgba(56, 189, 248, 0.15)", "rgba(56, 189, 248, 0.45)"),
    "scaffold": ("#C4B5FD", "rgba(139, 92, 246, 0.15)", "rgba(139, 92, 246, 0.40)"),
}

_KPI_ACCENTS: dict[str, str] = {
    "cyan": "#38BDF8",
    "critical": "#EF4444",
    "high": "#F97316",
    "medium": "#EAB308",
    "low": "#38BDF8",
    "emerald": "#10B981",
    "violet": "#8B5CF6",
    "slate": "#64748B",
}


def inject_soc_theme() -> None:
    """Apply dark cybersecurity styling tokens and card classes."""
    st.markdown(
        """
        <style>
        .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2.5rem;
            max-width: 1400px;
        }
        [data-testid="stSidebar"] {
            border-right: 1px solid #1E293B;
        }
        .soc-safety-banner {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 0.75rem;
            background: linear-gradient(90deg, rgba(14, 116, 144, 0.22), rgba(17, 24, 39, 0.95));
            border: 1px solid rgba(56, 189, 248, 0.35);
            border-left: 4px solid #38BDF8;
            border-radius: 10px;
            padding: 0.75rem 1rem;
            margin-bottom: 1.25rem;
        }
        .soc-safety-text {
            color: #E2E8F0;
            font-size: 0.90rem;
            line-height: 1.45;
        }
        .soc-safety-text strong {
            color: #7DD3FC;
            letter-spacing: 0.03em;
        }
        .soc-section-header {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 0.5rem;
            padding-bottom: 0.65rem;
            margin-bottom: 1rem;
            border-bottom: 1px solid #1E293B;
        }
        .soc-section-title {
            color: #F8FAFC;
            font-size: 1.35rem;
            font-weight: 700;
            letter-spacing: -0.01em;
            margin: 0;
        }
        .soc-section-subtitle {
            color: #94A3B8;
            font-size: 0.90rem;
            margin: 0.2rem 0 0 0;
        }
        .soc-kpi-card {
            background: #111827;
            border: 1px solid #1E293B;
            border-radius: 12px;
            padding: 0.95rem 1.05rem;
            margin-bottom: 0.75rem;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
        }
        .soc-kpi-label {
            color: #94A3B8;
            font-size: 0.76rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            margin-bottom: 0.35rem;
        }
        .soc-kpi-value {
            color: #F8FAFC;
            font-size: 1.75rem;
            font-weight: 700;
            line-height: 1.15;
            margin-bottom: 0.25rem;
        }
        .soc-kpi-subtitle {
            color: #64748B;
            font-size: 0.80rem;
        }
        .soc-badge {
            display: inline-block;
            padding: 0.22rem 0.62rem;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 700;
            letter-spacing: 0.05em;
            text-transform: uppercase;
            line-height: 1.3;
            white-space: nowrap;
        }
        .soc-panel {
            background: #111827;
            border: 1px solid #1E293B;
            border-radius: 12px;
            padding: 1.1rem 1.2rem;
            margin-bottom: 1rem;
        }
        .soc-panel-title {
            color: #F1F5F9;
            font-size: 1.02rem;
            font-weight: 600;
            margin: 0 0 0.45rem 0;
        }
        .soc-panel-body {
            color: #94A3B8;
            font-size: 0.90rem;
            line-height: 1.5;
            margin: 0;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def severity_badge_html(severity: str) -> str:
    """Return HTML markup for a semantic severity pill badge."""
    normalized = str(severity or "unknown").strip().lower()
    text_color, bg_color, border_color = _SEVERITY_STYLES.get(
        normalized,
        ("#CBD5E1", "rgba(100, 116, 139, 0.16)", "rgba(100, 116, 139, 0.40)"),
    )
    label = html.escape(normalized.upper())
    return (
        f'<span class="soc-badge" '
        f'style="color:{text_color};background:{bg_color};border:1px solid {border_color};">'
        f"{label}</span>"
    )


def status_badge_html(status: str, label: str | None = None) -> str:
    """Return HTML markup for a semantic workflow or decision status pill badge."""
    normalized = str(status or "unknown").strip().lower().replace(" ", "_")
    text_color, bg_color, border_color = _STATUS_STYLES.get(
        normalized,
        ("#CBD5E1", "rgba(100, 116, 139, 0.16)", "rgba(100, 116, 139, 0.40)"),
    )
    display_text = label if label is not None else normalized.replace("_", " ")
    safe_label = html.escape(str(display_text).upper())
    return (
        f'<span class="soc-badge" '
        f'style="color:{text_color};background:{bg_color};border:1px solid {border_color};">'
        f"{safe_label}</span>"
    )


def render_severity_badge(severity: str) -> None:
    """Render a severity pill badge in Streamlit."""
    st.markdown(severity_badge_html(severity), unsafe_allow_html=True)


def render_status_badge(status: str, label: str | None = None) -> None:
    """Render a status pill badge in Streamlit."""
    st.markdown(status_badge_html(status, label=label), unsafe_allow_html=True)


def render_safety_banner() -> None:
    """Render the mandatory SIMULATED ONLY operational safety banner."""
    badge = status_badge_html("simulated_only", label="SIMULATED ONLY")
    st.markdown(
        f"""
        <div class="soc-safety-banner">
            <div class="soc-safety-text">
                <strong>EDUCATIONAL SIMULATION ENVIRONMENT:</strong>
                All detections, LangGraph investigations, and containment actions run strictly on synthetic logs.
                No real networks, firewalls, or user accounts are modified.
            </div>
            <div>{badge}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_section_header(
    title: str,
    subtitle: str = "",
    badge_status: str | None = None,
    badge_label: str | None = None,
) -> None:
    """Render a clean SOC section header with optional status badge."""
    safe_title = html.escape(title)
    subtitle_html = (
        f'<p class="soc-section-subtitle">{html.escape(subtitle)}</p>'
        if subtitle
        else ""
    )
    badge_html = (
        f"<div>{status_badge_html(badge_status, label=badge_label)}</div>"
        if badge_status
        else ""
    )
    st.markdown(
        f"""
        <div class="soc-section-header">
            <div>
                <h2 class="soc-section-title">{safe_title}</h2>
                {subtitle_html}
            </div>
            {badge_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(
    label: str,
    value: str | int,
    subtitle: str = "",
    accent: str = "cyan",
) -> None:
    """Render a styled dark KPI card with an accent border."""
    accent_color = _KPI_ACCENTS.get(accent.lower(), _KPI_ACCENTS["cyan"])
    safe_label = html.escape(str(label))
    safe_value = html.escape(str(value))
    subtitle_html = (
        f'<div class="soc-kpi-subtitle">{html.escape(str(subtitle))}</div>'
        if subtitle
        else ""
    )
    st.markdown(
        f"""
        <div class="soc-kpi-card" style="border-top: 3px solid {accent_color};">
            <div class="soc-kpi-label">{safe_label}</div>
            <div class="soc-kpi-value">{safe_value}</div>
            {subtitle_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_info_panel(title: str, body: str) -> None:
    """Render a bordered dark informational card."""
    st.markdown(
        f"""
        <div class="soc-panel">
            <div class="soc-panel-title">{html.escape(title)}</div>
            <p class="soc-panel-body">{html.escape(body)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
