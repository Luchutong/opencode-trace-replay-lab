from dataclasses import dataclass


@dataclass(frozen=True)
class ActionCard:
    title: str
    summary: str
    action_label: str
    action_url: str
    badge_text: str = ""
    badge_tone: str = "neutral"


@dataclass(frozen=True)
class DigestOptions:
    locale: str = "en"
    max_summary_chars: int = 160
    heading: str = ""
