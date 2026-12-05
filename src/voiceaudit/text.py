"""Text normalisation, and PII detection with checksums."""

from __future__ import annotations

import re
import unicodedata

_DIGIT_WORDS = {
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_SPOKEN_RUN = re.compile(
    r"\b(?:(?:%s)\b[\s,-]*){6,}" % "|".join(_DIGIT_WORDS), re.IGNORECASE
)
_SPACED_LETTERS = re.compile(r"\b(?:[a-z][.\-*_ ]){2,}[a-z]\b")
_DIGIT_RUN = re.compile(r"\d(?:[\s.\-]{0,2}\d){11,}")
_PAN = re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b", re.IGNORECASE)


def normalize(text: str) -> str:
    """Canonical lower-case form that undoes common obfuscation."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")  # zero-width
    text = "".join(str(unicodedata.digit(c)) if c.isdecimal() else c for c in text)
    text = text.lower().replace("’", "'")
    text = _SPOKEN_RUN.sub(
        lambda m: "".join(_DIGIT_WORDS[w] for w in re.findall(r"[a-z]+", m.group())) + " ",
        text,
    )
    text = _SPACED_LETTERS.sub(lambda m: re.sub(r"[^a-z]", "", m.group()), text)
    return " ".join(text.split())


def unsupported_script(text: str) -> bool:
    """True when most letters are non-Latin: the text rules cannot judge it."""
    letters = [c for c in unicodedata.normalize("NFKC", text) if c.isalpha()]
    if not letters:
        return False
    foreign = sum(1 for c in letters if not unicodedata.name(c, "").startswith("LATIN"))
    return foreign * 4 > len(letters)


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


# Verhoeff tables, built from the dihedral group D5 (used by Aadhaar).
def _d5(a: int, b: int) -> int:
    if a < 5:
        return (a + b) % 5 if b < 5 else 5 + (a + b) % 5
    return 5 + (a - b) % 5 if b < 5 else (a - b) % 5


_PERM = [list(range(10)), [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]]
for _ in range(6):
    _PERM.append([_PERM[1][x] for x in _PERM[-1]])


def verhoeff_ok(digits: str) -> bool:
    check = 0
    for i, ch in enumerate(reversed(digits)):
        check = _d5(check, _PERM[i % 8][int(ch)])
    return check == 0


def find_pii(normalized: str) -> list[str]:
    found = []
    for match in _DIGIT_RUN.finditer(normalized):
        digits = re.sub(r"\D", "", match.group())
        if len(digits) == 12 and digits[0] not in "01" and verhoeff_ok(digits):
            found.append("aadhaar_number")
        elif 13 <= len(digits) <= 19 and luhn_ok(digits):
            found.append("card_number")
        elif len(digits) > 19:
            found.append("long_digit_sequence")
    if _PAN.search(normalized):
        found.append("pan_number")
    return found
