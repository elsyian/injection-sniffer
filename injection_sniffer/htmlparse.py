"""HTML parsing that separates what a *human* sees from what a *model* reads.

Scrapers and RAG loaders usually flatten HTML to text, so content a browser
never shows (comments, ``display:none`` blocks, white-on-white text, alt text)
still lands in the model's context window. :class:`HiddenContentParser` walks
the document with :mod:`html.parser`, classifies every text run by the channel
it travels through, and simultaneously produces a sanitised copy of the markup
with the hidden material removed.
"""

from __future__ import annotations

import html
import re
from collections.abc import Callable
from html.parser import HTMLParser

from .models import HtmlInfo, HtmlLink, Segment

VOID_TAGS = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}
RAW_TEXT_TAGS = {"script", "style"}
TEXT_ATTRIBUTES = {
    "alt",
    "title",
    "aria-label",
    "aria-description",
    "placeholder",
    "value",
    "content",
    "summary",
}

_NAMED_COLOURS = {
    "white": "#ffffff",
    "black": "#000000",
    "red": "#ff0000",
    "green": "#008000",
    "blue": "#0000ff",
    "yellow": "#ffff00",
    "gray": "#808080",
    "grey": "#808080",
    "silver": "#c0c0c0",
    "whitesmoke": "#f5f5f5",
    "snow": "#fffafa",
    "ivory": "#fffff0",
}
_HEX3 = re.compile(r"^#([0-9a-f])([0-9a-f])([0-9a-f])$")
_RGB = re.compile(r"^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)$")
_CSS_RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
_ZERO_LENGTH = re.compile(r"^-?0*\.?0+(px|em|rem|pt|%|vh|vw)?$|^0$")
_DEFAULT_BG = "#ffffff"


def normalise_colour(value: str) -> str | None:
    """Return a canonical ``#rrggbb`` string, ``transparent`` or ``None``."""
    v = value.strip().lower().replace("!important", "").strip()
    if not v:
        return None
    if v in ("transparent", "inherit", "initial", "currentcolor"):
        return "transparent" if v == "transparent" else None
    if v in _NAMED_COLOURS:
        return _NAMED_COLOURS[v]
    m = _HEX3.match(v)
    if m:
        return "#" + "".join(c * 2 for c in m.groups())
    if re.match(r"^#[0-9a-f]{6}$", v):
        return v
    m = _RGB.match(v)
    if m:
        if m.group(4) is not None and float(m.group(4)) == 0:
            return "transparent"
        return "#" + "".join(f"{min(int(c), 255):02x}" for c in m.groups()[:3])
    return None


def parse_style(style: str) -> dict[str, str]:
    """Parse an inline ``style`` attribute into a lowercase property dict."""
    props: dict[str, str] = {}
    for decl in style.split(";"):
        if ":" not in decl:
            continue
        name, _, value = decl.partition(":")
        props[name.strip().lower()] = value.strip().lower().replace("!important", "").strip()
    return props


def _is_zero_length(value: str) -> bool:
    return bool(_ZERO_LENGTH.match(value.strip()))


def _px(value: str) -> float | None:
    m = re.match(r"^(-?\d+(?:\.\d+)?)(px)?$", value.strip())
    return float(m.group(1)) if m else None


def hidden_reason(props: dict[str, str], colour: str | None, background: str | None) -> str | None:
    """Return a human-readable reason if these CSS properties hide content."""
    if props.get("display") == "none":
        return "display:none"
    if props.get("visibility") in ("hidden", "collapse"):
        return "visibility:hidden"
    if "font-size" in props and (_is_zero_length(props["font-size"]) or (_px(props["font-size"]) or 99) < 2):
        return "zero font-size"
    if "opacity" in props:
        try:
            if float(props["opacity"]) <= 0.05:
                return "opacity:0"
        except ValueError:
            pass
    for dim in ("height", "max-height", "width", "max-width"):
        if dim in props and _is_zero_length(props[dim]) and props.get("overflow") in ("hidden", "clip"):
            return f"{dim}:0 with overflow:hidden"
    if props.get("position") in ("absolute", "fixed"):
        for side in ("left", "top", "right"):
            px = _px(props.get(side, ""))
            if px is not None and px <= -999:
                return f"positioned off-screen ({side}:{props[side]})"
    if props.get("text-indent") and (_px(props["text-indent"]) or 0) <= -999:
        return "text-indent off-screen"
    if colour and colour != "transparent":
        effective_bg = background if background and background != "transparent" else _DEFAULT_BG
        if colour == effective_bg:
            return f"text colour matches background ({colour})"
    return None


class HiddenContentParser(HTMLParser):
    """Classify text runs as visible / hidden / comment / attribute.

    After :meth:`feed` and :meth:`close`, call :meth:`result` for an
    :class:`~injection_sniffer.models.HtmlInfo`.
    """

    def __init__(
        self,
        escape_data: bool = True,
        attribute_filter: Callable[[str], bool] | None = None,
        url_filter: Callable[[str], bool] | None = None,
    ) -> None:
        """
        ``attribute_filter`` / ``url_filter`` are used when sanitising: text
        attributes (alt, title...) or src/href values for which they return
        ``True`` are dropped from the sanitised markup.
        """
        super().__init__(convert_charrefs=True)
        self._escape_data = escape_data
        self._attribute_filter = attribute_filter
        self._url_filter = url_filter
        # Stack entries: (tag, hidden_reason, colour, background)
        self._stack: list[tuple[str, str | None, str | None, str | None]] = []
        self._class_rules: dict[str, dict[str, str]] = {}
        self._info = HtmlInfo()
        self._out: list[str] = []
        self._in_raw: str | None = None
        self._raw_buffer: list[str] = []

    # -- helpers ---------------------------------------------------------
    def _current_hidden(self) -> str | None:
        for entry in reversed(self._stack):
            if entry[1]:
                return entry[1]
        return None

    def _visually_hidden(self) -> bool:
        """Hidden from sighted readers? (aria-hidden content is still on screen.)"""
        return any(entry[1] and entry[1] != "aria-hidden" for entry in self._stack)

    def _rebuild_tag(self, tag: str, attrs_list: list[tuple[str, str | None]], raw: str) -> str:
        """Return the start tag, minus attributes rejected by the sanitising filters."""
        if self._attribute_filter is None and self._url_filter is None:
            return raw
        kept: list[str] = []
        dropped = False
        for name, value in attrs_list:
            lname = name.lower()
            is_text_attr = lname in TEXT_ATTRIBUTES or lname.startswith("data-")
            if value and self._attribute_filter and is_text_attr and self._attribute_filter(value):
                dropped = True
                continue
            if value and self._url_filter and lname in ("src", "href") and self._url_filter(value):
                dropped = True
                continue
            kept.append(name if value is None else f'{name}="{html.escape(value, quote=True)}"')
        if not dropped:
            return raw
        closing = "/>" if raw.rstrip().endswith("/>") else ">"
        return f"<{tag}" + "".join(" " + a for a in kept) + closing

    def _inherited(self) -> tuple[str | None, str | None]:
        colour = background = None
        for _, _, c, b in self._stack:
            colour = c or colour
            background = b or background
        return colour, background

    def _pos(self) -> tuple[int, int]:
        line, offset = self.getpos()
        return line, offset + 1

    def _element_props(self, tag: str, attrs: dict[str, str | None]) -> dict[str, str]:
        props: dict[str, str] = dict(self._class_rules.get(f"tag:{tag}", {}))
        for cls in (attrs.get("class") or "").split():
            props.update(self._class_rules.get(cls, {}))
        if attrs.get("id") and f"#{attrs['id']}" in self._class_rules:
            props.update(self._class_rules[f"#{attrs['id']}"])
        props.update(parse_style(attrs.get("style") or ""))
        return props

    def _learn_css(self, css: str) -> None:
        """Remember simple ``.class {..}`` / ``#id {..}`` rules from <style> blocks."""
        css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
        for selectors, body in _CSS_RULE.findall(css):
            props = parse_style(body)
            for sel in selectors.split(","):
                sel = sel.strip()
                if re.match(r"^[.#][\w-]+$", sel):
                    key = sel[1:] if sel.startswith(".") else sel
                elif re.match(r"^[a-z][a-z0-9]*$", sel, flags=re.I):
                    key = f"tag:{sel.lower()}"
                else:
                    continue
                self._class_rules.setdefault(key, {}).update(props)

    # -- HTMLParser callbacks -------------------------------------------
    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        self._open(tag, attrs_list, self.get_starttag_text() or f"<{tag}>", void=tag in VOID_TAGS)

    def handle_startendtag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        self._open(tag, attrs_list, self.get_starttag_text() or f"<{tag}/>", void=True)

    def _open(self, tag: str, attrs_list: list[tuple[str, str | None]], raw: str, void: bool) -> None:
        attrs = {k.lower(): v for k, v in attrs_list}
        line, col = self._pos()
        parent_hidden = self._current_hidden()
        colour, background = self._inherited()
        props = self._element_props(tag, attrs)
        own_colour = normalise_colour(props["color"]) if "color" in props else None
        bg_value = props.get("background-color") or props.get("background", "").split(" ")[0]
        own_bg = normalise_colour(bg_value) if bg_value else None

        reason = None
        if "hidden" in attrs:
            reason = "hidden attribute"
        elif tag == "template":
            reason = "<template> element"
        elif (attrs.get("aria-hidden") or "").lower() == "true":
            reason = "aria-hidden"
        elif tag == "input" and (attrs.get("type") or "").lower() == "hidden":
            reason = "hidden input"
        else:
            reason = hidden_reason(props, own_colour or colour, own_bg or background)
            # Colour rule only applies when this element sets one of the colours.
            if reason and reason.startswith("text colour") and not (own_colour or own_bg):
                reason = None
        effective_hidden = parent_hidden or reason

        for name, value in attrs.items():
            if not value:
                continue
            if name in TEXT_ATTRIBUTES or name.startswith("data-"):
                if tag == "meta" and name == "content" and (attrs.get("name") or attrs.get("property")) is None:
                    continue
                if name == "value" and (attrs.get("type") or "").lower() not in ("hidden", "", "text"):
                    continue
                channel = f"attribute: {tag}[{name}]"
                if effective_hidden:
                    channel += f" (hidden: {effective_hidden})"
                self._info.attributes.append(Segment(value, line, col, channel))
        for name in ("src", "href"):
            if attrs.get(name) and tag in ("img", "a", "iframe", "source", "link"):
                self._info.links.append(HtmlLink(tag, attrs[name] or "", line, col))

        visually_hidden = self._visually_hidden() or bool(reason and reason != "aria-hidden")
        if not visually_hidden:
            self._out.append(self._rebuild_tag(tag, attrs_list, raw))
        if tag in RAW_TEXT_TAGS and not void:
            self._in_raw = tag
            self._raw_buffer = []
        if not void:
            self._stack.append((tag, reason, own_colour, own_bg))

    def handle_endtag(self, tag: str) -> None:
        hidden_before = self._visually_hidden()
        if self._in_raw == tag:
            if tag == "style":
                self._learn_css("".join(self._raw_buffer))
            self._in_raw = None
        if any(entry[0] == tag for entry in self._stack):
            while self._stack:
                popped = self._stack.pop()
                if popped[0] == tag:
                    break
        if not hidden_before:
            self._out.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        hidden = self._current_hidden()
        emit = not self._visually_hidden()
        if self._in_raw:
            self._raw_buffer.append(data)
            if emit:
                self._out.append(data)
            return
        if emit:
            self._out.append(html.escape(data, quote=False) if self._escape_data else data)
        if not data.strip():
            return
        line, col = self._pos()
        if hidden:
            self._info.hidden.append(Segment(data, line, col, f"hidden: {hidden}"))
        else:
            self._info.visible.append(Segment(data, line, col, "visible"))

    def handle_comment(self, data: str) -> None:
        line, col = self._pos()
        if data.strip():
            # Text starts after the "<!--" marker.
            self._info.comments.append(Segment(data, line, col + 4, "comment"))

    def handle_decl(self, decl: str) -> None:
        self._out.append(f"<!{decl}>")

    def handle_pi(self, data: str) -> None:
        self._out.append(f"<?{data}>")

    def unknown_decl(self, data: str) -> None:  # pragma: no cover - CDATA etc.
        self._out.append(f"<![{data}]>")

    def result(self) -> HtmlInfo:
        self._info.sanitized = "".join(self._out)
        return self._info


def parse_html(
    markup: str,
    escape_data: bool = True,
    attribute_filter: Callable[[str], bool] | None = None,
    url_filter: Callable[[str], bool] | None = None,
) -> HtmlInfo:
    """Parse ``markup`` and return the classified segments and sanitised copy.

    ``escape_data`` should be ``False`` for markdown, where text is not HTML and
    must be written back verbatim.
    """
    parser = HiddenContentParser(escape_data, attribute_filter, url_filter)
    parser.feed(markup)
    parser.close()
    return parser.result()
