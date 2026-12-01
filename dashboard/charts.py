"""Altair chart builders styled for the MicroSOC dark cybersecurity theme."""

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

import altair as alt
import pandas as pd


def _style_dark_chart(chart: alt.Chart, height: int = 260) -> alt.Chart:
    """Apply consistent transparent-dark chart styling."""
    return (
        chart.properties(height=height)
        .configure(background="transparent")
        .configure_view(stroke=None)
        .configure_axis(
            labelColor="#CBD5E1",
            titleColor="#94A3B8",
            gridColor="#1E293B",
            domainColor="#334155",
            tickColor="#334155",
        )
        .configure_legend(
            labelColor="#CBD5E1",
            titleColor="#94A3B8",
        )
    )


def build_severity_chart(overview: Mapping[str, int]) -> alt.Chart:
    """Build an Altair bar chart of alerts grouped by severity."""
    data = pd.DataFrame(
        [
            {"Severity": "Critical", "Count": int(overview.get("critical", 0))},
            {"Severity": "High", "Count": int(overview.get("high", 0))},
            {"Severity": "Medium", "Count": int(overview.get("medium", 0))},
            {"Severity": "Low", "Count": int(overview.get("low", 0))},
        ]
    )
    order = ["Critical", "High", "Medium", "Low"]
    colors = ["#EF4444", "#F97316", "#EAB308", "#38BDF8"]

    chart = (
        alt.Chart(data)
        .mark_bar(cornerRadiusTopLeft=6, cornerRadiusTopRight=6)
        .encode(
            x=alt.X("Severity:N", sort=order, title=None),
            y=alt.Y("Count:Q", title="Alert Count", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color(
                "Severity:N",
                scale=alt.Scale(domain=order, range=colors),
                legend=None,
            ),
            tooltip=["Severity:N", "Count:Q"],
        )
    )
    return _style_dark_chart(chart, height=260)


def build_detection_source_chart(overview: Mapping[str, int]) -> alt.Chart:
    """Build an Altair donut chart comparing Rule-Based vs. ML detections."""
    data = pd.DataFrame(
        [
            {"Source": "Rule-Based", "Count": int(overview.get("rule_based", 0))},
            {"Source": "ML-Based (ML-001)", "Count": int(overview.get("ml_based", 0))},
        ]
    )
    domain = ["Rule-Based", "ML-Based (ML-001)"]
    colors = ["#38BDF8", "#8B5CF6"]

    chart = (
        alt.Chart(data)
        .mark_arc(innerRadius=54, outerRadius=96, stroke="#090D16", strokeWidth=2)
        .encode(
            theta=alt.Theta("Count:Q"),
            color=alt.Color(
                "Source:N",
                scale=alt.Scale(domain=domain, range=colors),
                legend=alt.Legend(orient="bottom", title=None),
            ),
            tooltip=["Source:N", "Count:Q"],
        )
    )
    return _style_dark_chart(chart, height=260)


def build_activity_timeline_chart(timeline: Sequence[Mapping[str, Any]]) -> alt.Chart:
    """Build an Altair multi-series timeline from real event and alert counts."""
    records: list[dict[str, Any]] = []
    for point in timeline:
        bucket = str(point.get("time_bucket") or "")
        records.append(
            {
                "Time (UTC)": bucket,
                "Series": "Raw Security Events",
                "Count": int(point.get("events", 0)),
            }
        )
        records.append(
            {
                "Time (UTC)": bucket,
                "Series": "Detected Alerts",
                "Count": int(point.get("alerts", 0)),
            }
        )

    df = pd.DataFrame(records)
    chart = (
        alt.Chart(df)
        .mark_line(point=True, strokeWidth=2.5)
        .encode(
            x=alt.X("Time (UTC):O", title="Time Bucket (UTC)"),
            y=alt.Y("Count:Q", title="Volume", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color(
                "Series:N",
                scale=alt.Scale(
                    domain=["Raw Security Events", "Detected Alerts"],
                    range=["#38BDF8", "#F97316"],
                ),
                legend=alt.Legend(orient="top", title=None),
            ),
            tooltip=["Time (UTC):O", "Series:N", "Count:Q"],
        )
    )
    return _style_dark_chart(chart, height=270)


def build_top_entities_chart(
    rows: Sequence[Mapping[str, Any]],
    entity_key: str,
    entity_label: str,
    bar_color: str = "#38BDF8",
) -> alt.Chart:
    """Build an Altair horizontal bar chart for top targeted IPs or usernames."""
    data = pd.DataFrame(
        [
            {
                entity_label: str(row.get(entity_key) or "unknown"),
                "Alerts": int(row.get("alert_count", 0)),
                "Events": int(row.get("event_count", 0)),
            }
            for row in rows
        ]
    )
    chart = (
        alt.Chart(data)
        .mark_bar(color=bar_color, cornerRadiusTopRight=5, cornerRadiusBottomRight=5)
        .encode(
            x=alt.X("Alerts:Q", title="Alerts Triggered", axis=alt.Axis(tickMinStep=1)),
            y=alt.Y(f"{entity_label}:N", sort="-x", title=None),
            tooltip=[f"{entity_label}:N", "Alerts:Q", "Events:Q"],
        )
    )
    return _style_dark_chart(chart, height=230)


def build_evidence_timeline_chart(evidence: Sequence[Mapping[str, Any]]) -> alt.Chart | None:
    """Build a chronological Altair timeline from correlated evidence timestamps."""
    rows: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, Mapping):
            continue
        raw_ts = item.get("timestamp")
        if not isinstance(raw_ts, str) or not raw_ts.strip():
            continue
        normalized = f"{raw_ts.strip()[:-1]}+00:00" if raw_ts.strip().endswith("Z") else raw_ts.strip()
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        else:
            parsed = parsed.astimezone(timezone.utc)

        rows.append(
            {
                "Timestamp": parsed,
                "Event Time (UTC)": parsed.strftime("%Y-%m-%d %H:%M:%S"),
                "Event ID": str(item.get("event_id") or "unknown"),
                "Event Type": str(item.get("event_type") or "unknown"),
                "Severity": str(item.get("severity") or "unknown").lower(),
                "Source IP": str(item.get("source_ip") or "—"),
                "Username": str(item.get("username") or "—"),
                "Matched By": ", ".join(str(r) for r in (item.get("match_reasons") or [])) or "—",
            }
        )

    if not rows:
        return None

    df = pd.DataFrame(rows)
    domain = ["critical", "high", "medium", "low"]
    colors = ["#EF4444", "#F97316", "#EAB308", "#38BDF8"]

    chart = (
        alt.Chart(df)
        .mark_circle(size=140, opacity=0.92, stroke="#090D16", strokeWidth=1.5)
        .encode(
            x=alt.X("Timestamp:T", title="Event Timestamp (UTC)"),
            y=alt.Y("Event Type:N", title="Event Category"),
            color=alt.Color(
                "Severity:N",
                scale=alt.Scale(domain=domain, range=colors),
                legend=alt.Legend(orient="top", title=None),
            ),
            tooltip=[
                "Event ID:N",
                "Event Time (UTC):N",
                "Event Type:N",
                "Severity:N",
                "Source IP:N",
                "Username:N",
                "Matched By:N",
            ],
        )
    )
    return _style_dark_chart(chart, height=220)
