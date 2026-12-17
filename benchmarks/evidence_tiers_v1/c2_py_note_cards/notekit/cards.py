import html

from .models import ActionCard
from .textfmt import collapse_whitespace, truncate_excerpt

_ALLOWED_TONES = frozenset({"neutral", "info", "warn", "error"})


def _normalize_tone(tone: str) -> str:
    cleaned = collapse_whitespace(tone).lower()
    return cleaned if cleaned in _ALLOWED_TONES else "neutral"


def render_badge(label: str, tone: str = "neutral") -> str:
    text = collapse_whitespace(label)
    if not text:
        return ""
    css_tone = _normalize_tone(tone)
    safe_label = html.escape(text, quote=True)
    return f'<span class="nk-badge nk-badge-{css_tone}">{safe_label}</span>'


def render_notice_banner(heading: str, detail: str, tone: str = "info") -> str:
    css_tone = _normalize_tone(tone)
    safe_heading = html.escape(collapse_whitespace(heading), quote=True)
    safe_detail = html.escape(collapse_whitespace(detail), quote=True)
    return (
        f'<div class="nk-banner nk-banner-{css_tone}">'
        f"<strong>{safe_heading}</strong>"
        f"<p>{safe_detail}</p>"
        "</div>"
    )


def render_action_card(card: ActionCard, *, max_summary_chars: int = 160) -> str:
    """Render a notification card with title, summary, optional badge, and action link."""
    safe_title = html.escape(collapse_whitespace(card.title), quote=True)
    safe_summary = html.escape(truncate_excerpt(card.summary, max_summary_chars), quote=True)
    safe_label = html.escape(collapse_whitespace(card.action_label) or "Open", quote=True)
    safe_url = html.escape(collapse_whitespace(card.action_url) or "/", quote=True)
    badge_html = render_badge(card.badge_text, card.badge_tone)

    return (
        '<article class="nk-card">'
        f'<header class="nk-card-head"><h3>{safe_title}</h3>{badge_html}</header>'
        f'<p class="nk-card-body">{safe_summary}</p>'
        f'<footer class="nk-card-foot"><a class="nk-btn" href="{safe_url}">{safe_label}</a></footer>'
        "</article>"
    )
