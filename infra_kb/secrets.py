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
import unicodedata
from dataclasses import dataclass

# A space may stand in for the usual separator ("api key", "pass word"). The short names pw and
# pass count only as a whole word, so that passenger and bypass are left alone.
SECRET_WORDS = (r"pass[ \t_-]{0,3}w[o0]rd|passwd|pwd|pass[ \t_-]{0,3}phrase|passcode|secret|token|credential|"
                r"api[ \t_-]{0,3}key|access[ \t_-]{0,3}key|(?<![a-z])(?:pw|pass)(?![a-z])|(?-i:(?<=[a-z])(?:Pw|Pass)(?![a-z]))")
# A value with spaces or commas is taken whole only when the name ends in one of those words,
# so that password_policy = "Rotate every 90 days" is left alone.
ENDS_IN_SECRET_WORD = re.compile(rf"(?i)(?:{SECRET_WORDS})s?[_\d]*$")
CONTAINS_SECRET_WORD = re.compile(rf"(?i)(?:{SECRET_WORDS})")
# A column or row named "password_policy" or "token_age" holds a setting, not a secret.
SETTING_SUFFIX = re.compile(r"(?i)(?:^|[^a-z])(?:policy|policies|age|count|length|ttl|expiry|expires?|expired|rotated|"
                            r"rotation|last|date|days|status|updated|changed|required|enabled|min|max|"
                            r"manager|vault|url|type|field|file|path)$")
NOT_A_VALUE = re.compile(r"(?i)^(?:|-+|n/?a|none|null|nil|tbd|yes|no|true|false|\*+|x+|\?)$")
ZERO_WIDTH = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f"
                        "\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0]")
ODD_SPACE = re.compile("[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]")
# (rule id, pattern). Group "secret" is the part to mask; without it the whole match is masked.
RULES: list[tuple[str, re.Pattern]] = [
    ("aws-access-key-id", re.compile(r"\b(?P<secret>(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b")),
    ("github-token", re.compile(r"\b(?P<secret>(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{36})\b")),
    ("github-fine-grained-token", re.compile(r"\b(?P<secret>github_pat_\w{82})\b")),
    ("gitlab-token", re.compile(r"\b(?P<secret>glpat-[\w-]{20,300})")),
    ("slack-token", re.compile(r"\b(?P<secret>xox[baprs]-[0-9a-zA-Z-]{10,250})")),
    ("slack-app-token", re.compile(r"(?i)\b(?P<secret>xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)")),
    ("slack-webhook-url", re.compile(
        r"\bhooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/(?P<secret>[\w+/-]{20,})")),
    ("stripe-key", re.compile(r"\b(?P<secret>(?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})\b")),
    ("gcp-api-key", re.compile(r"\b(?P<secret>AIza[\w-]{35})\b")),
    ("anthropic-api-key", re.compile(r"\b(?P<secret>sk-ant-[\w-]{20,300})")),
    ("openai-api-key", re.compile(
        r"\b(?P<secret>sk-(?:(?:proj|svcacct|admin)-[\w-]{20,300}|[a-zA-Z0-9]{32,300}))")),
    ("huggingface-token", re.compile(r"\b(?P<secret>hf_[a-zA-Z0-9]{30,100})\b")),
    ("npm-token", re.compile(r"\b(?P<secret>npm_[a-zA-Z0-9]{36})\b")),
    ("azure-storage-key", re.compile(r"(?i)\bAccountKey=(?P<secret>[a-z0-9+/]{40,200}={0,2})")),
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
        rf"(?i)(?<![\w.-])(?=[\w.-]*?(?:{SECRET_WORDS}))(?P<name>[\w.-]+(?:[ \t]+[\w.-]+){{0,2}})"
        r"(?:\\*[\"'])?[*`]*\s*(?::=|=>|[:=])[*`]*\s*"
        r"(?:\\+[\"'](?P<escaped>[^\"'\\\n]{8,})"
        r"|(?P<q>[\"'`])(?P<quoted>(?:\\.|(?!(?P=q))[^\\\n])*)(?P=q)"
        r"|[\"'`]?(?P<bare>[^\s\"'`,;]{8,}"
        # A comma or semicolon early in the value, unless what follows it is the next name=value pair.
        r"|[^\s\"'`,;]{1,7}(?:[,;](?![\w.-]+[ \t]*[:=])[^\s\"'`,;]+)+))")),
    # A command-line flag and its value after a space: --password Xk3...
    ("generic-password", re.compile(
        r"(?<![\w-])--?(?P<flag>[\w-]+)[ \t]+[\"']?"
        r"(?P<secret>[^\s\"'`,;<>$-][^\s\"'`,;]{7,})")),
    # <password>value</password>
    ("xml-element", re.compile(
        r"<(?P<element>[\w.:-]{1,60})(?:[ \t][^<>]{0,200})?>[ \t]*(?P<secret>[^<>\s][^<>]*)</")),
    # Commands whose option is always a password: sshpass -p Xk3..., redis-cli -a Xk3...
    ("command-password", re.compile(
        r"\b(?:sshpass[ \t]+-p[ \t]*|redis-cli\b[^\n|;&]{0,200}?[ \t]-a[ \t]+)[\"']?"
        r"(?P<secret>[^\s\"'`;<>$]{3,})")),
    # curl -u user:password
    ("generic-password", re.compile(
        r"(?<!\S)(?:-u[ \t]+|--user[ \t=]+)[\"']?[\w.@-]+:(?P<secret>[^\s\"'`,;<>$]{8,})")),
]
GENERIC_MIN_ENTROPY = 3.0
ENTROPY_CHECKED = ("generic-password",)
# Passwords and opaque tokens have no public prefix, so no part of them is shown.
NO_PREVIEW = ("url-password", "bearer-token", "authorization-header", "generic-password", "slack-webhook-url",
              "azure-storage-key", "xml-element", "command-password")
# Private keys span lines, so they are handled apart from the one-line rules above.
KEY_BEGIN = re.compile(r"-{4,5} ?BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
KEY_END = re.compile(r"-{4,5} ?END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
KEY_HEADER = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|MessageID|Hash|Charset):")
KEY_MATERIAL = re.compile(r"[A-Za-z0-9+/]{20,}|^[A-Za-z0-9+/]{8,}={0,2}$")
KEY_LINE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")  # a whole line of key body
QUOTE_PREFIX = ">| \t"
# Not secrets: documentation examples and placeholders (Gitleaks ignores these too). The whole
# value has to read as one: a real password can happen to contain the word "example".
PLACEHOLDER_WORDS = frozenset("example examples changeme placeholder your redacted removed".split())
FILLER_WORDS = frozenset(  # words that may stand next to one of those: your-api-key-here
    "change me my our the a an is goes here this with replace insert enter value actual own strong password passwd "
    "pass pwd secret token key api access app db user username bearer sk pk live test xoxb ghp".split())
PLACEHOLDER_SHAPE = re.compile(r"<.*>|\$\{.*\}|\{\{.*\}\}|\*{3,}|(?i:.*x{8,}.*)|"
                               r"AKIA[A-Z0-9]*EXAMPLE|wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")  # both from AWS docs


@dataclass(frozen=True)
class SecretFinding:
    rule: str
    line: int  # 1-based
    preview: str  # the first four characters of a key with a known format, else empty


def is_placeholder(value: str) -> bool:
    """Whether a value is a stand-in such as changeme123, your-token-here, <password> or ${TOKEN}."""
    if PLACEHOLDER_SHAPE.fullmatch(value):
        return True
    words = re.findall(r"[^\W\d_]+", value.lower())
    marked = [w for w in words if w in PLACEHOLDER_WORDS or re.fullmatch("x{4,}", w)]
    return bool(marked) and all(w in marked or w in FILLER_WORDS for w in words)


def entropy(text: str) -> float:
    counts = {c: text.count(c) for c in set(text)}
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def marker(rule: str) -> str:
    return f"[secret removed: {rule}]"


def normalize(text: str) -> str:
    """Fold look-alikes before matching: full-width letters, zero-width characters inside a name
    and unusual spaces would otherwise slip past every pattern. This also strips a leading BOM."""
    text = unicodedata.normalize("NFKC", text)
    return ODD_SPACE.sub(" ", ZERO_WIDTH.sub("", text))


def scan(text: str, tabular: bool = False, delimiter: str | None = None) -> tuple[str, list[SecretFinding]]:
    """Return the text with every secret masked, and where each one was. tabular=True reads
    the text as a CSV or TSV export, so a column named like a password is masked whole.
    delimiter is the one the file will be read with; without it, it is worked out from the header."""
    text = normalize(text)
    findings: list[SecretFinding] = []
    if tabular:
        text = mask_delimited(text, findings, delimiter)
    lines, key_findings = mask_private_keys(text.split("\n"))
    findings += key_findings
    mask_markdown_tables(lines, findings)
    out = []
    for line_no, line in enumerate(lines, start=1):
        for rule, pattern in RULES:
            def mask(m: re.Match, rule=rule) -> str:
                group, secret = secret_of(m)
                groups = m.groupdict()
                if "secret removed" in m.group(0) or is_placeholder(secret):
                    return m.group(0)
                if groups.get("element") is not None and not (
                        ENDS_IN_SECRET_WORD.search(groups["element"]) and worth_masking(secret)):
                    return m.group(0)
                if group == "bare" and re.match(r"[^,;]{1,7}[,;]", secret) and not (
                        re.search(r"\d", secret) and re.search(r"[A-Z]", secret) and re.search(r"[a-z]", secret)):
                    return m.group(0)  # a short word and a comma: a list, not a password
                if rule in ENTROPY_CHECKED and (len(secret) < 8 or entropy(secret) < GENERIC_MIN_ENTROPY):
                    return m.group(0)
                if groups.get("flag") is not None and not CONTAINS_SECRET_WORD.search(groups["flag"]):
                    return m.group(0)
                findings.append(SecretFinding(rule, line_no, "" if rule in NO_PREVIEW else secret[:4]))
                start = m.start(group)
                return line_slice(m, start, start + len(secret), marker(rule))

            line = pattern.sub(mask, line)
        out.append(line)
    return "\n".join(out), sorted(findings, key=lambda f: f.line)


# --- tables: a secret named by a header or by the cell before it ---------------------------


def is_secret_name(name: str) -> bool:
    """Whether a column header or a table cell names a secret ("db_password", "**API key**:")."""
    name = name.strip(" \t\r*`~:")
    if name.endswith(")"):
        name = name.rpartition("(")[0].strip()
    return (0 < len(name) <= 40 and len(name.split()) <= 4 and bool(CONTAINS_SECRET_WORD.search(name))
            and not SETTING_SUFFIX.search(name))


def worth_masking(value: str) -> bool:
    value = value.strip(" \t\r*`")
    return not (NOT_A_VALUE.match(value) or is_placeholder(value) or "secret removed" in value)


def cells_to_mask(names: list[str], secret_columns: set[int], header: bool) -> dict[int, str]:
    """Which cells of one row to mask, and why: a secret column, or the cell after a secret name."""
    if header:
        return {}
    found = {i: "secret-column" for i in secret_columns if i < len(names)}
    for i, name in enumerate(names[:-1]):
        if i not in found and is_secret_name(name):
            found.setdefault(i + 1, "secret-row")
    return {i: rule for i, rule in found.items() if worth_masking(names[i])}


def mask_markdown_tables(lines: list[str], findings: list[SecretFinding]) -> None:
    """Mask password columns, and "| password | value |" rows, in Markdown tables (in place)."""
    secret_columns: set[int] = set()
    for n, line in enumerate(lines):
        body = line.lstrip("> \t")
        if not body.startswith("|"):
            secret_columns = set()
            continue
        prefix = line[: len(line) - len(body)]
        cells = re.split(r"(?<!\\)\|", body)[1:]
        if all(re.fullmatch(r"\s*:?-+:?\s*", c) for c in cells if c.strip()) and any(c.strip() for c in cells):
            continue
        following = lines[n + 1].lstrip("> \t").split("|") if n + 1 < len(lines) else []
        header = len(following) > 1 and all(re.fullmatch(r"\s*:?-+:?\s*", c) for c in following if c.strip()) \
            and any(c.strip() for c in following)
        if header:
            secret_columns = {i for i, c in enumerate(cells) if is_secret_name(c)}
            continue
        todo = cells_to_mask(cells, secret_columns, header=False)
        if not todo:
            continue
        for i, rule in todo.items():
            lead = cells[i][: len(cells[i]) - len(cells[i].lstrip())]
            trail = cells[i][len(cells[i].rstrip()):]
            cells[i] = lead + marker(rule) + trail
            findings.append(SecretFinding(rule, n + 1, ""))
        lines[n] = prefix + "|" + "|".join(cells)


def mask_delimited(text: str, findings: list[SecretFinding], delimiter: str | None = None) -> str:
    """Mask the columns of a CSV/TSV export whose header names a secret, and the cell after a
    "password" cell in a name,value layout. Quoting and the number of lines are kept."""
    if not CONTAINS_SECRET_WORD.search(text):
        return text
    head = next((ln for ln in text.split("\n", 50) if ln.strip()), "")
    delim = delimiter or max(",;\t", key=head.count)
    records, fields, start, quoted, i, n = [], [], 0, False, 0, len(text)
    while i < n:  # one pass, no regular expression, so no input can make it slow
        c = text[i]
        if quoted:
            if c == '"':
                if text.startswith('""', i):
                    i += 1
                else:
                    quoted = False
        elif c == '"' and i == start:  # only here does the csv module see an opening quote too
            quoted = True
        elif c == delim or c == "\n":
            fields.append((start, i))
            start = i + 1
            if c == "\n":
                records.append(fields)
                fields = []
        i += 1
    fields.append((start, n))
    records.append(fields)

    def decode(a: int, b: int) -> str:
        raw = text[a:b].strip()
        return raw[1:-1].replace('""', '"') if len(raw) >= 2 and raw[0] == raw[-1] == '"' else raw

    edits, secret_columns, seen_header = [], set(), False
    for fields in records:
        names = [decode(a, b) for a, b in fields]
        if not any(names):
            continue
        header = not seen_header
        if header:
            secret_columns, seen_header = {i for i, c in enumerate(names) if is_secret_name(c)}, True
        for i, rule in cells_to_mask(names, secret_columns, header).items():
            a, b = fields[i]
            raw = text[a:b]
            edits.append((a + len(raw) - len(raw.lstrip()), b - (len(raw) - len(raw.rstrip())), rule))
    out, last, line = [], 0, 1
    for a, b, rule in edits:
        newlines = text.count("\n", a, b)
        line += text.count("\n", last, a)
        out.append(text[last:a])
        out.append(marker(rule) if not newlines else f'"{marker(rule)}{chr(10) * newlines}"')
        findings.append(SecretFinding(rule, line, ""))
        line += newlines
        last = b
    out.append(text[last:])
    return "".join(out)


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
