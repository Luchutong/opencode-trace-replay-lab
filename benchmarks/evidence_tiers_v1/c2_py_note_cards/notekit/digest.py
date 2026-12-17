import html
from collections.abc import Iterable

from .cards import render_action_card
from .locales import get_locale_string
from .models import ActionCard, DigestOptions
from .textfmt import collapse_whitespace


def build_digest_html(cards: Iterable[ActionCard], options: DigestOptions | None = None) -> str:
    opts = options or DigestOptions()
    heading = collapse_whitespace(opts.heading) or get_locale_string(opts.locale, "digest_title")
    footer = get_locale_string(opts.locale, "footer_note")
    rendered_cards = [
        render_action_card(item, max_summary_chars=opts.max_summary_chars)
        for item in cards
    ]
    if not rendered_cards:
        empty_msg = html.escape(get_locale_string(opts.locale, "empty_state"), quote=True)
        body_html = f'<p class="nk-empty">{empty_msg}</p>'
    else:
        body_html = "\n".join(rendered_cards)

    safe_heading = html.escape(heading, quote=True)
    safe_footer = html.escape(footer, quote=True)
    return (
        '<section class="nk-digest">'
        f"<h2>{safe_heading}</h2>"
        f"{body_html}"
        f'<footer class="nk-digest-foot">{safe_footer}</footer>'
        "</section>"
    )
