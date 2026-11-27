"""Dark theme: loads assets/style.css (works fully offline)."""

from .constants import BASE_DIR

CSS = "<style>" + (BASE_DIR / "assets" / "style.css").read_text(encoding="utf-8") + "</style>"
