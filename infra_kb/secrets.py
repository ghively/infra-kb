"""Find credentials in source files before they reach the store, and mask them.

Exports and runbooks sometimes carry a pasted key or password. A knowledge base that
indexes them would hand that secret to anyone who searches, and to every AI agent on
the MCP server. So every source file is scanned as it is read: matches are replaced
with a marker in everything the store keeps, and `check` lists where they were so the
source can be fixed. The original file is never changed.

The rules are adapted from Gitleaks (https://github.com/gitleaks/gitleaks, MIT licence,
copyright (c) 2019 Zachary Rice): the same patterns for the token formats below, the
same idea of keyword plus entropy for generic passwords, and the same habit of ignoring
documentation examples. It is a small subset, written for the standard library; run
Gitleaks itself on your repositories for full coverage.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

SECRET_WORDS = r"password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key"
# A value with spaces or commas is taken whole only when the name ends in one of those words,
# so that password_policy = "Rotate every 90 days" is left alone.
ENDS_IN_SECRET_WORD = re.compile(rf"(?i)(?:{SECRET_WORDS})[_\d]*$")
# (rule id, pattern). Group "secret" is the part to mask; without it the whole match is masked.
RULES: list[tuple[str, re.Pattern]] = [
    ("aws-access-key-id", re.compile(r"\b(?P<secret>(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b")),
    ("github-token", re.compile(r"\b(?P<secret>(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{36})\b")),
    ("github-fine-grained-token", re.compile(r"\b(?P<secret>github_pat_\w{82})\b")),
    ("slack-token", re.compile(r"\b(?P<secret>xox[baprs]-[0-9a-zA-Z-]{10,250})")),
    ("stripe-key", re.compile(r"\b(?P<secret>(?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})\b")),
    ("gcp-api-key", re.compile(r"\b(?P<secret>AIza[\w-]{35})\b")),
    ("jwt", re.compile(r"\b(?P<secret>ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9/_-]{17,}\.[a-zA-Z0-9/_-]{10,}={0,2})")),
    # The password in scheme://user:password@host. A port number before / or ? is not one.
    # The lookbehinds here and below start each long run once, so long lines stay fast.
    ("url-password", re.compile(
        r"(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@\"'`]*(?:@[\w.-]*)?:(?!\d{1,5}[/?])"
        r"(?P<secret>[^\s\"'`<>]+)@(?=[\w\[])")),
    # Any bearer token, except an ordinary word ("bearer authentication").
    ("bearer-token", re.compile(
        r"\b(?i:bearer)[ \t]+(?!(?:[A-Za-z][a-z]*(?:-[a-z]+)*)(?![\w.~+/=|%!-]*[A-Z0-9_~+/=|%!]))"
        r"(?P<secret>[\w.~+/=|:%!-]{8,})")),
    # In an Authorization header any value is a credential, even one that looks like a word.
    ("authorization-header", re.compile(
        r"(?i)authorization[\\\"']*\s*[:=]\s*[\\\"']*(?:bearer|basic|token|apikey)[ \t]+"
        r"(?P<secret>[^\s\"'`,;<>\\$\[{]{8,})")),
    # A value assigned to a word like password or token: the value must look random enough.
    ("generic-password", re.compile(
        rf"(?i)(?<![\w.-])(?=[\w.-]*?(?:{SECRET_WORDS}))(?P<name>[\w.-]+)"
        r"(?:\\*[\"'])?[*`]*\s*(?::=|=>|[:=])[*`]*\s*"
        r"(?:\\+[\"'](?P<escaped>[^\"'\\\n]{8,})"
        r"|(?P<q>[\"'`])(?P<quoted>(?:\\.|(?!(?P=q))[^\\\n])*)(?P=q)"
        r"|[\"'`]?(?P<bare>[^\s\"'`,;]{8,}))")),
]
GENERIC_MIN_ENTROPY = 3.0
# Passwords and opaque tokens have no public prefix, so no part of them is shown.
NO_PREVIEW = ("url-password", "bearer-token", "authorization-header", "generic-password")
# Private keys span lines, so they are handled apart from the one-line rules above.
KEY_BEGIN = re.compile(r"-{4,5} ?BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
KEY_END = re.compile(r"-{4,5} ?END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
KEY_HEADER = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|MessageID|Hash|Charset):")
KEY_MATERIAL = re.compile(r"[A-Za-z0-9+/]{20,}|^[A-Za-z0-9+/]{8,}={0,2}$")
KEY_LINE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")  # a whole line of key body
QUOTE_PREFIX = ">| \t"
# Not secrets: documentation examples and placeholders (Gitleaks ignores these too).
ALLOW = re.compile(r"(?i)example|changeme|placeholder|your[_-]|xxxx|\*\*\*|^<.*>$|^\$\{|^\{\{|redacted|removed")


@dataclass(frozen=True)
class SecretFinding:
    rule: str
    line: int  # 1-based
    preview: str  # the first four characters of a key with a known format, else empty


def entropy(text: str) -> float:
    counts = {c: text.count(c) for c in set(text)}
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def marker(rule: str) -> str:
    return f"[secret removed: {rule}]"


def scan(text: str) -> tuple[str, list[SecretFinding]]:
    """Return the text with every secret masked, and where each one was."""
    lines, findings = mask_private_keys(text.split("\n"))
    out = []
    for line_no, line in enumerate(lines, start=1):
        for rule, pattern in RULES:
            def mask(m: re.Match, rule=rule) -> str:
                group, secret = secret_of(m)
                if ALLOW.search(secret) or (rule == "generic-password"
                                            and (len(secret) < 8 or entropy(secret) < GENERIC_MIN_ENTROPY)):
                    return m.group(0)
                findings.append(SecretFinding(rule, line_no, "" if rule in NO_PREVIEW else secret[:4]))
                start = m.start(group)
                return line_slice(m, start, start + len(secret), marker(rule))

            line = pattern.sub(mask, line)
        out.append(line)
    return "\n".join(out), sorted(findings, key=lambda f: f.line)


def secret_of(m: re.Match) -> tuple[str, str]:
    """Which group of a match holds the secret, and the part of it to mask."""
    groups = m.groupdict()
    if "secret" in groups:
        return "secret", groups["secret"]
    group = next(g for g in ("escaped", "quoted", "bare") if groups[g] is not None)
    value = groups[group]
    if group == "quoted" and not (ENDS_IN_SECRET_WORD.search(groups["name"]) and len(value) <= 64):
        value = re.match(r"[^\s,;]*", value).group(0)
    return group, value


def key_material_follows(lines: list[str]) -> bool:
    """Whether what follows a BEGIN line looks like a key: its first line of content, or
    a whole line of key body a little further down (after "..." or a comment)."""
    content = [line.strip().lstrip(QUOTE_PREFIX) for line in lines[:10]]
    first = next((line for line in content if line and not KEY_HEADER.match(line)), "")
    return bool(KEY_MATERIAL.search(first)) or any(KEY_LINE.fullmatch(line) for line in content)


def mask_key_tails(lines: list[str], findings: list[SecretFinding]) -> None:
    """A paste that lost its BEGIN line: mask the key body above a lone END line."""
    for i, line in enumerate(lines):
        if not KEY_END.search(line):
            continue
        first = i
        while first and re.fullmatch(r"[A-Za-z0-9+/]{4,}={0,2}", lines[first - 1].strip().lstrip(QUOTE_PREFIX)):
            first -= 1
        if any(len(body.strip()) >= 20 for body in lines[first:i]):
            findings.append(SecretFinding("private-key", first + 1, ""))
            lines[first:i] = [marker("private-key")] * (i - first)


def mask_private_keys(lines: list[str]) -> tuple[list[str], list[SecretFinding]]:
    """Mask each private key from BEGIN through END, keeping the number of lines. A block
    with no END is masked to the end of the file. A BEGIN line with no key after it is
    only a mention, and just the header is masked."""
    lines, findings, mark = list(lines), [], marker("private-key")

    def whole(line: str) -> str:
        return line[: len(line) - len(line.lstrip())] + mark if line.strip() else line

    i, pos = 0, 0
    while i < len(lines):
        begin = KEY_BEGIN.search(lines[i], pos)
        if not begin:
            i, pos = i + 1, 0
            continue
        findings.append(SecretFinding("private-key", i + 1, begin.group(0)[:4]))
        head, rest = lines[i][: begin.start()], lines[i][begin.end():]
        last, end = i, KEY_END.search(lines[i], begin.end())
        while not end and last + 1 < len(lines) and not KEY_BEGIN.search(lines[last + 1]):
            last += 1
            end = KEY_END.search(lines[last])
        if end:
            tail = lines[last][end.end():]
            if last == i:
                lines[i] = head + mark + tail
            else:
                lines[i] = head + mark
                lines[i + 1:last] = [whole(line) for line in lines[i + 1:last]]
                lines[last] = whole(lines[last][: end.end()]) + tail
            i, pos = last, len(lines[last]) - len(tail)
            continue
        # No END: cut off, or only a mention.
        inline = re.match(r"\s*\\[rn]", rest) or KEY_MATERIAL.search(rest.strip())
        if key_material_follows(lines[i + 1:]):
            lines[i] = head + mark
            lines[i + 1:] = [whole(line) for line in lines[i + 1:]]
        elif inline:  # the whole key was on this line, as in a JSON string: keep what follows it
            quote = rest.find('"')
            lines[i] = head + mark + (rest[quote:] if quote >= 0 else "")
        else:
            lines[i] = head + mark + rest
        i, pos = i + 1, 0
    mask_key_tails(lines, findings)
    return lines, findings


def line_slice(m: re.Match, start: int, end: int, replacement: str) -> str:
    """The whole match with [start, end) (positions in the line) replaced."""
    s0 = m.start()
    whole = m.group(0)
    return whole[: start - s0] + replacement + whole[end - s0:]
