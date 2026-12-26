# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0.
"""Masking credentials in what a container prints, before the runner keeps it.

The runner saves the end of stage 1's output as bomlens-stage1.log, which is
kept with the scan's results, and passes every line to on_log. Both get each
line after LogMasker has replaced:

- what the engine's own log masker replaces (mask_log_stream in
  docker/lib/source-detect.sh; tests/test-credential-masking.sh checks the two
  agree): the user and password of a URL, an Authorization value, a Bearer or
  Basic credential, the value given to a token, password, secret, API key or
  npmrc _auth name (so _authToken, mavenPassword, systemProp...proxyPassword),
  and the text of a <password>, <passphrase>, <token> or <secret> element;
- every value the caller listed (RunnerPolicy.log_mask_values), wherever it
  appears and in any case, a URL also in the forms _url_forms lists, and the credential values read from the settings files the caller
  mounted (secret_values_from_settings), for a value printed without its name
  (in an npm user config also what an _auth or _password value decodes to),
  and the credentials in an image scan's registry-auth file
  (secret_values_from_docker_config); and, where the backend resolves them
  (Docker), the SecretRef values of the policy's env, with the host of the
  match service address (url_host_forms).

Each listed or read value is also masked in its URL-encoded and JSON-escaped
forms. A value printed in another encoding (base64, for one) is not found,
nor a value split across two lines; the backends join the pieces of a long
line before it gets here (backend.joined_lines).
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import urllib.parse
import stat
from pathlib import Path
from typing import Iterable

MASK = "***"
# Shorter values would mask ordinary words of the log.
MIN_VALUE_LENGTH = 4
MAX_VALUES = 256
MAX_VALUE_LENGTH = 4096
_SETTINGS_FILE_MAX = 1024 * 1024
_SETTINGS_DIR_FILES = 64

_WS = r"[ \t\r\f\v]"
_Q = "[\"']"
# The engine's log rules, in the same order (source-snapshot.py has the same
# Python form).
_LOG_RULES = [
    (re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*://)[^/\s\"']+@"), r"\1***@"),
    (re.compile(r"([Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]" + _Q + "?"
                + _WS + "*[:=]" + _WS + "*" + _Q + r"?)([A-Za-z]+" + _WS + r"+)?[^\s\"',;]+"),
     r"\1\2***"),
    (re.compile(r"([Bb]earer|[Bb]asic)" + _WS + r"+[A-Za-z0-9._~+/=-]{8,}"), r"\1 ***"),
    (re.compile(r"((token|password|passwd|secret|api[_-]?key|_auth)" + _Q + "?" + _WS
                + "*[:=]" + _WS + "*" + _Q + r"?)[^\s\"',;&]+", re.IGNORECASE), r"\1***"),
    (re.compile(r"(<(password|passphrase|token|secret|Password|Passphrase|Token|Secret)>)"
                r"[^<]+(</)"), r"\1***\3"),
]

# Credential values in the settings files, by form:
# Maven settings.xml and settings-security.xml elements.
_XML_SECRET = re.compile(r"<(password|passphrase|master|token|secret)>\s*([^<]+?)\s*</\1>",
                         re.IGNORECASE)
# A Maven <httpHeaders> property: <name>Authorization</name><value>...</value>.
_XML_HEADER = re.compile(r"<name>\s*([^<]*)\s*</name>\s*<value>\s*([^<]+?)\s*</value>", re.IGNORECASE)
# A property whose key names a credential (gradle.properties, an init script's
# assignment): key=value, key: value, key = "value", key "value". The words in
# the first group may stand anywhere in the key (keystorePassword,
# repoTokenValue); Pass and Pw only at its end (repoPass, nexusPw); Key only at
# its end and after api, access, secret, private or auth (apiKey,
# signing.secretKey, AWS_ACCESS_KEY). So sonar.projectKey, signing.keyId,
# signing.key or a keystore path are not read as credentials. A key that only
# ends like one (a "bypass" setting) has its value masked as well, which hides
# that value in the log and nothing more.
_CREDENTIAL_KEY = r"(?:[A-Za-z0-9_.-]{0,128}?(?:secret|token|password|passwd|pwd|credential|auth)[A-Za-z0-9_.-]{0,128}" \
                  r"|[A-Za-z0-9_.-]{0,128}?(?:pass|pw|(?:api|access|secret|private|auth)[_.-]?key))"
_PROPERTY = re.compile(r"^[ \t]*(?:systemProp\.)?(?P<key>" + _CREDENTIAL_KEY + r")[ \t]*[=:][ \t]*(?P<value>\S.*?)[ \t]*$",
                       re.IGNORECASE | re.MULTILINE)
_SCRIPT = re.compile(r"(?<![A-Za-z0-9_.-])(?P<key>" + _CREDENTIAL_KEY + r")(?![A-Za-z0-9_-])(?:\.set)?[ \t]*(?:=|\(|[ \t])[ \t]*"
                     r"(?P<q>[\"'])(?P<value>[^\"'\n]+)(?P=q)", re.IGNORECASE)
# Header names of a Maven <httpHeaders> property that carry a credential:
# Authorization, Private-Token, Job-Token, X-Api-Key, X-JFrog-Art-Api.
# An npm user config's credential, alone or after a //host/ prefix:
# //npm.corp.example/:_authToken=..., _auth=... (base64 of user:password),
# _password=... (base64 of the password). Lines are split as npm's ini reader
# splits them, at a CR or an LF.
_NPMRC_KEY = re.compile(r"^(?://[^\s=]*:)?(?P<key>_authToken|_auth|_password)$", re.IGNORECASE)
_NPMRC_SPACE = " \t\f\v\u00a0\ufeff"
_HEADER_NAMES = re.compile(r"authorization|token|password|secret|api[_-]?key|credential|(?:^|[-_ ])api(?:$|[-_ ])",
                           re.IGNORECASE)
_NOT_SECRET = {"true", "false", "yes", "no", "none", "null"}


def mask_line(line: str) -> str:
    """The engine's log rules alone (mask_log_stream)."""
    for pattern, repl in _LOG_RULES:
        line = pattern.sub(repl, line)
    return line


def check_mask_values(values: Iterable[object]) -> tuple[str, ...]:
    """The caller's values to mask, checked. Raises ValueError naming the
    problem, never the value."""
    out: list[str] = []
    for value in values or ():
        if not isinstance(value, str):
            raise ValueError("a value to mask is not a string")
        if any(c in value for c in "\0\n\r"):
            raise ValueError("a value to mask holds a line break")
        if not MIN_VALUE_LENGTH <= len(value) <= MAX_VALUE_LENGTH:
            raise ValueError(f"a value to mask must be {MIN_VALUE_LENGTH} to {MAX_VALUE_LENGTH} characters")
        if value not in out:
            out.append(value)
    if len(out) > MAX_VALUES:
        raise ValueError(f"at most {MAX_VALUES} values to mask")
    return tuple(out)


# A value that is code reading the credential from elsewhere
# (System.getenv("X"), findProperty("x"), providers.gradleProperty("x")).
_CODE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\(")


def _usable(value: str) -> bool:
    value = value.strip().strip("\"'")
    return (len(value) >= MIN_VALUE_LENGTH and value.lower() not in _NOT_SECRET
            and "${" not in value and "$(" not in value and not _CODE.match(value))


_DEFAULT_PORTS = {"http": "80", "https": "443"}
_URL = re.compile(r"^(?:sparse\+)?(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?:(?P<userinfo>[^/\s@]+)@)?"
                  r"(?P<host>[^/\s:@]+)(?::(?P<port>[0-9]{1,5}))?(?P<path>/[^\s]*)?$")


def _url_forms(value: str) -> list[str]:
    """The forms a tool may print a URL value in: without a sparse+ prefix
    (Cargo's sparse registries), with and without a trailing /, with and
    without the scheme's default port, always with the host (a path alone is
    also the path of other registries and of local folders). The user and
    password, alone and together, which a tool can print without the rest."""
    m = _URL.match(value)
    if not m:
        return []
    scheme, userinfo, host = m.group("scheme"), m.group("userinfo"), m.group("host")
    port, path = m.group("port"), (m.group("path") or "").rstrip("/")
    default = _DEFAULT_PORTS.get(scheme.lower())
    ports = {port} if port else {None}
    if default and (port is None or port == default):
        ports = {None, default}
    out: list[str] = []
    for prefix in ("", "sparse+"):
        for with_user in ({True, False} if userinfo else {False}):
            for p in ports:
                base = f"{prefix}{scheme}://{userinfo + '@' if with_user else ''}{host}{':' + p if p else ''}{path}"
                out += [base, base + "/"]
    if userinfo:
        out.append(userinfo)
        if ":" in userinfo:
            out.append(userinfo.split(":", 1)[1])
    return out


def url_host_forms(value: str) -> list[str]:
    """The host of an address, as the engine prints it in a warning about the
    match service (host_of in docker/lib/scanoss_client.py): lower case, no
    trailing dot, an IPv6 address in brackets, and the port when it is not
    the scheme's default; also the host alone without a port, and for a
    host outside ASCII its IDNA (punycode) form in the same ways. A value
    without a scheme is read as https. Each form of MIN_VALUE_LENGTH or more;
    a shorter host would hide unrelated text."""
    text = value.strip()
    try:
        parts = urllib.parse.urlsplit(text if "://" in text else "https://" + text)
        host, port = parts.hostname, parts.port
    except (ValueError, TypeError):
        return []
    host = (host or "").rstrip(".")
    if not host:
        return []
    hosts = [f"[{host}]" if ":" in host else host]
    # A host with letters outside ASCII is sent, and can be printed, in its
    # IDNA (punycode) form too.
    if not host.isascii():
        try:
            hosts.append(host.encode("idna").decode("ascii").lower())
        except UnicodeError:
            pass
    custom = port is not None and port != {"https": 443, "http": 80}.get(parts.scheme)
    out = []
    for h in hosts:
        if custom:
            out.append(f"{h}:{port}")
        out.append(h)
    return [f for f in out if len(f) >= MIN_VALUE_LENGTH]


def _encoded(part: str) -> list[str]:
    """A part of a value (the value, or one of its _url_forms), also
    URL-encoded and JSON-escaped."""
    out: list[str] = []
    for form in (part, urllib.parse.quote(part, safe=""), urllib.parse.quote_plus(part, safe=""),
                 urllib.parse.quote(part, safe="/:"), json.dumps(part)[1:-1],
                 json.dumps(part, ensure_ascii=False)[1:-1]):
        if form not in out:
            out.append(form)
    return out


def secret_values_from_text(text: str) -> list[str]:
    """Credential values written in a Maven or Gradle settings file or an npm
    user config."""
    found: list[str] = []
    for m in _XML_SECRET.finditer(text):
        found.append(m.group(2))
    for m in _XML_HEADER.finditer(text):
        if _HEADER_NAMES.search(m.group(1)):
            found.append(m.group(2))
    for m in _PROPERTY.finditer(text):
        found.append(m.group("value").strip().strip("\"'"))
    for m in _SCRIPT.finditer(text):
        found.append(m.group("value"))
    for key, value in _npmrc_entries(text):
        found.append(value)
        if key.lower() != "_authtoken":
            found += _base64_secrets(value)
    out: list[str] = []
    for value in found:
        value = value.strip()
        if _usable(value) and value not in out:
            out.append(value)
        # A Basic or Bearer header value: the credential after the scheme too.
        parts = value.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in ("basic", "bearer") and _usable(parts[1]) \
                and parts[1] not in out:
            out.append(parts[1])
    return out


def _ini_unquote(text: str) -> str:
    """A key or value as npm's ini reader takes it: a quoted text without
    its quotes, otherwise the text before an unescaped ; or # with \\;,
    \\# and \\\\ unescaped (and then without its quotes)."""
    text = text.strip(_NPMRC_SPACE)
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    out, escaped = [], False
    for ch in text:
        if escaped:
            out.append(ch if ch in ";#\\" else "\\" + ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch in ";#":
            break
        else:
            out.append(ch)
    if escaped:
        out.append("\\")
    text = "".join(out).strip(_NPMRC_SPACE)
    # "value" # comment: the quotes go too, so the value itself is masked.
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1]
    return text


def _json_string(text: str) -> str | None:
    """A double-quoted text read as a JSON string, as npm's ini reader reads
    it, or None."""
    if len(text) < 2 or text[0] != '"' or text[-1] != '"':
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, str) else None


def _npmrc_entries(text: str) -> list[tuple[str, str]]:
    """The credential keys of an npm user config with their values."""
    out: list[tuple[str, str]] = []
    for line in re.split(r"[\r\n]+", text):
        line = line.strip(_NPMRC_SPACE)
        if not line or line[0] in ";#" or "=" not in line:
            continue
        raw_key, raw_value = line.split("=", 1)
        key = _ini_unquote(raw_key)
        m = _NPMRC_KEY.match(_json_string(raw_key.strip(_NPMRC_SPACE)) or key)
        if not m:
            continue
        value = _ini_unquote(raw_value)
        out.append((m.group("key"), value))
        # A double-quoted value is read as JSON, so its escapes are undone.
        unescaped = _json_string(raw_value.strip(_NPMRC_SPACE))
        if unescaped is not None and unescaped != value:
            out.append((m.group("key"), unescaped))
        # The text as written, should a tool print the line without parsing it.
        written = raw_value.strip(_NPMRC_SPACE).strip("\"'")
        if written != value:
            out.append((m.group("key"), written))
    return out


def _base64_secrets(value: str) -> list[str]:
    """What an npmrc _auth or _password value decodes to: the whole text, and
    for user:password the password, which a tool may print without the
    rest."""
    try:
        text = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return []
    if not text.isprintable():
        return []
    out = [text]
    if ":" in text:
        out.append(text.split(":", 1)[1])
    return out


def _read_small(path: Path) -> str | None:
    """A regular file, opened without following a link, up to 1 MiB."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(_SETTINGS_FILE_MAX + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > _SETTINGS_FILE_MAX:
        return None
    return data.decode("utf-8", "replace")


def secret_values_from_settings(paths: Iterable[Path]) -> list[str]:
    """Credential values in the mounted settings files (a folder: the files in
    it). A file that cannot be read adds nothing; the log rules still apply."""
    out: list[str] = []
    for path in paths:
        files = [Path(path)]
        try:
            if stat.S_ISDIR(os.lstat(path).st_mode):
                files = sorted(Path(path).iterdir())[:_SETTINGS_DIR_FILES]
        except OSError:
            continue
        for f in files:
            text = _read_small(f)
            if text is None:
                continue
            for value in secret_values_from_text(text):
                if value not in out:
                    out.append(value)
    return out


# Letters Go's encoding/json matches to an ASCII one when it matches a key to
# a field (dotless i, dotted capital I, long s, Kelvin sign).
_GO_FOLD = str.maketrans({"\u0131": "i", "\u0130": "i", "\u017f": "s", "\u212a": "k"})


def _go_key(key: str) -> str:
    return key.translate(_GO_FOLD).casefold()


def _json_pairs(value: object) -> list[tuple[str, object]]:
    """An object decoded with object_pairs_hook=list as its pairs; a JSON
    array (a list of other values) or a scalar as none."""
    if not isinstance(value, list):
        return []
    return [p for p in value if isinstance(p, tuple) and len(p) == 2 and isinstance(p[0], str)]


def secret_values_from_docker_config(path: Path) -> list[str]:
    """Credential values in a Docker config file (an image scan's
    registry-auth): of each auths entry the auth value and what it decodes to
    (user:password, and the password alone), password, identitytoken and
    registrytoken. Keys are matched whatever their case, and a key given
    twice gives both values, as syft and Trivy (Go's encoding/json) match
    a key to a field whatever its case. A file that cannot be read or is
    not such JSON adds nothing; the log rules still apply."""
    text = _read_small(Path(path))
    if text is None:
        return []
    try:
        # Every object as its list of (key, value) pairs, duplicates kept.
        doc = json.loads(text, object_pairs_hook=list)
    except (ValueError, RecursionError):
        return []
    found: list[str] = []
    for key, auths in _json_pairs(doc):
        if _go_key(key) != "auths":
            continue
        for _, entry in _json_pairs(auths)[:256]:
            for name, value in _json_pairs(entry):
                name = _go_key(name)
                if name in ("auth", "password", "identitytoken", "registrytoken") and isinstance(value, str):
                    found.append(value)
                    if name == "auth":
                        found += _base64_secrets(value)
    out: list[str] = []
    for value in found:
        value = value.strip()
        if _usable(value) and value not in out:
            out.append(value)
    return out


# The characters that match an ASCII letter when case is ignored (KELVIN
# SIGN, LONG S, the dotted and dotless I), as that letter. U+0130 is also the
# one character whose lowercase is longer, so after this line.lower() keeps
# the positions of line.
_CASE_SPECIALS = str.maketrans({"\u212a": "k", "\u017f": "s", "\u0130": "i", "\u0131": "i"})
_ANCHOR = re.compile(r"[A-Za-z0-9]+")


def _anchor(part: str) -> str | None:
    """The longest run of ASCII letters and digits in a part, lowercased.
    Every form of the part (URL-encoded, JSON-escaped) holds it, so a line
    without it cannot hold any of them."""
    runs = _ANCHOR.findall(part)
    return max(runs, key=len).lower() if runs else None


class _Group:
    """The forms of the parts that share an anchor."""

    def __init__(self) -> None:
        self.forms: list[str] = []
        self.ascii: list[str] = []
        self.other: re.Pattern | None = None

    def done(self) -> None:
        self.forms.sort(key=lambda v: (-len(v), v))
        self.ascii = [f.lower() for f in self.forms if f.isascii()]
        other = [f for f in self.forms if not f.isascii()]
        self.other = _lookahead(other)


def _lookahead(forms: list[str]) -> re.Pattern | None:
    # A lookahead finds a match at every position, so overlapping matches are
    # all found; the longest form first gives the longest match there.
    if not forms:
        return None
    return re.compile("(?=(" + "|".join(re.escape(f) for f in forms) + "))", re.IGNORECASE)


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if out and start <= out[-1][1]:
            if end > out[-1][1]:
                out[-1] = (out[-1][0], end)
        else:
            out.append((start, end))
    return out


class LogMasker:
    """Every listed value (itself and its _url_forms, each in its _encoded forms) replaced
    wherever it appears, ignoring case. The places every form matches are
    found first and joined where they overlap or touch, then each joined
    place is replaced once, so values that overlap leave no tail. Then
    mask_line.

    A form is looked for only when its part's anchor (_anchor) is in the
    line, which keeps the cost of a line close to that of the values it
    holds."""

    def __init__(self, values: Iterable[str] = ()):
        groups: dict[str | None, _Group] = {}
        seen: set[str] = set()
        for v in values:
            if not isinstance(v, str):
                continue
            for part in [v] + _url_forms(v):
                forms = [f for f in _encoded(part) if len(f) >= MIN_VALUE_LENGTH and f not in seen]
                if not forms:
                    continue
                seen.update(forms)
                groups.setdefault(_anchor(part), _Group()).forms.extend(forms)
        for g in groups.values():
            g.done()
        self._always = groups.pop(None, None)
        self._groups = list(groups.items())

    def _spans(self, line: str) -> list[tuple[int, int]]:
        # An ASCII form matches line, ignoring case, exactly where its
        # lowercase is in this text, at the same positions.
        lowered = line.translate(_CASE_SPECIALS).lower()
        groups = [g for a, g in self._groups if a in lowered]
        if self._always is not None:
            groups.append(self._always)
        spans: list[tuple[int, int]] = []
        for g in groups:
            for f in g.ascii:
                i = lowered.find(f)
                while i >= 0:
                    spans.append((i, i + len(f)))
                    i = lowered.find(f, i + 1)
            if g.other is not None:
                spans += [(m.start(), m.end(1)) for m in g.other.finditer(line)]
        return spans

    def __call__(self, line: str) -> str:
        # The listed values first: a log rule could otherwise mask part of one
        # (the user part of a listed URL) and leave the rest.
        if self._groups or self._always is not None:
            spans = _merge(self._spans(line))
            if spans:
                pieces, last = [], 0
                for start, end in spans:
                    pieces += [line[last:start], MASK]
                    last = end
                pieces.append(line[last:])
                line = "".join(pieces)
        return mask_line(line)

    def __repr__(self) -> str:
        return "LogMasker(...)"
