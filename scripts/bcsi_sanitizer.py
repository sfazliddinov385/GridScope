"""Keep reversible identifiers on the caller's machine; check the final wire text."""
import re

TOKEN = re.compile(r"\[(?:NODE|SENSOR|POINT|ASSET|LINK|SITE|VLAN|NOTE)_[0-9]{3,6}\]")
ADDRESS = re.compile(
    r"(?<![a-zA-Z0-9])(?:\d{1,3}\.){3}\d{1,3}(?!\d)"
    r"|(?<![\da-f])(?:[\da-f]{2}[:-]){5}[\da-f]{2}(?![\da-f])"
    r"|(?<![\da-f])(?:[\da-f]{4}\.){2}[\da-f]{4}(?![\da-f])"
    r"|(?:[a-f\d]{0,4}:){2,}[a-f\d:]*[a-f\d]"
    r"|(?<![\w.])(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]{0,62}(?![\w.])"
    r"|\b(?:plc|rtu|hmi|scada|substation|vlan)[-_ ]+[a-z0-9][a-z0-9_-]*", re.I
)


class PrivacyError(ValueError):
    pass


class Sanitizer:
    def __init__(self):
        self._forward = {}
        self._reverse = {}

    def alias(self, kind, value):
        if kind not in {"NODE", "SENSOR", "POINT", "ASSET", "LINK", "SITE", "VLAN", "NOTE"}:
            raise PrivacyError("unsupported identifier type")
        if not isinstance(value, str) or not value or len(value) > 2048 or TOKEN.search(value):
            raise PrivacyError("invalid identifier or packet note")
        key = (kind, value)
        if key not in self._forward:
            token = f"[{kind}_{len(self._forward) + 1:03d}]"
            self._forward[key] = token
            self._reverse[token] = value
        return self._forward[key]

    def restore(self, token):
        if token not in self._reverse:
            raise PrivacyError("unknown alias")
        return self._reverse[token]

    def check(self, text):
        # Include the serialized schema and prompts in this final check.
        # Match registered identifiers as complete tokens (including short names).
        visible = TOKEN.sub("", text)
        if ADDRESS.search(visible):
            raise PrivacyError("network identifier detected in outbound content")
        for _, raw in self._forward:
            if re.search(r"(?<![\w-])" + re.escape(raw) + r"(?![\w-])", visible, re.I):
                raise PrivacyError("registered sensitive value detected in outbound content")
