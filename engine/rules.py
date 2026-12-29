"""Signature tốc độ cao trên chuỗi đã chuẩn hóa.

level="strong": đủ đặc hiệu để chặn ngay (fast path, không gọi ML).
level="weak"  : dấu hiệu đáng ngờ; chỉ làm tăng rủi ro / đưa vào Monitor.
Regex dùng khoảng lặp có chặn trên để tránh ReDoS.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str   # SQLi | XSS (rule hiện chỉ phủ hai loại này)
    technique: str
    level: str      # strong | weak
    pattern: re.Pattern


@dataclass(frozen=True)
class Hit:
    rule: Rule
    start: int      # vị trí trong chuỗi chuẩn hóa; -1 nếu chỉ khớp ở bản squashed
    end: int


def _r(rule_id: str, category: str, technique: str, level: str, pattern: str) -> Rule:
    return Rule(rule_id, category, technique, level, re.compile(pattern, re.I | re.S))


RULES: tuple[Rule, ...] = (
    _r("S001", "SQLi", "Union-based", "strong",
       r"\bunion\b[\s(]{1,10}(?:all\b[\s(]{1,10}|distinct\b[\s(]{1,10})?select\b\s{0,10}"
       r"(?:null\b|\d|'|\"|@|\*|\(|[\w.]{1,40}\s{0,5},|[\w.]{1,40}\s{1,5}from\b)"),
    _r("S002", "SQLi", "Tautology", "strong",
       r"['\"\)]\s{0,5}(?:or\b|\|\|)\s{0,5}\(?\s{0,3}(['\"]?)(\w{1,30})\1\s{0,3}=\s{0,3}['\"]?\2\b"),
    _r("S003", "SQLi", "Time-based Blind", "strong",
       r"(?:['\";)]|\b(?:and|or|select)\b).{0,40}?\b(?:sleep|pg_sleep|benchmark)\s{0,3}\(\s{0,3}\d"
       r"|\bwaitfor\s{1,5}delay\s{1,5}'"),
    _r("S004", "SQLi", "Stacked Queries", "strong",
       r";\s{0,5}(?:drop\s{1,5}(?:table|database)|delete\s{1,5}from|insert\s{1,5}into"
       r"|shutdown\b|exec(?:ute)?\b\s{0,5}(?:\(|xp_|sp_)|declare\s{1,5}@)"),
    _r("S005", "SQLi", "Error-based", "strong",
       r"\b(?:extractvalue|updatexml|utl_inaddr\.\w{1,30}|procedure\s{1,5}analyse)\s{0,3}\("),
    _r("S006", "SQLi", "File Access (INTO OUTFILE/LOAD_FILE)", "strong",
       r"\binto\s{1,5}(?:out|dump)file\s{1,5}['\"]|\bload_file\s{0,3}\("),
    _r("S101", "SQLi", "Schema Enumeration", "weak", r"\b(?:information_schema|sysobjects|pg_catalog)\b"),
    _r("S102", "SQLi", "Comment Truncation", "weak", r"['\")]\s{0,5}(?:--|#)"),
    _r("S103", "SQLi", "Boolean-based", "weak",
       r"\b(?:and|or)\b\s{1,5}['\"]?\d{1,10}['\"]?\s{0,3}(?:=|<|>)\s{0,3}['\"]?\d{1,10}"),
    _r("X001", "XSS", "Script Tag Injection", "strong", r"<\s{0,3}script[\s/>]"),
    _r("X002", "XSS", "Event Handler Injection", "strong",
       r"<[a-z][^>]{0,200}?[\s/\"']on[a-z]{3,30}\s{0,3}="),
    _r("X003", "XSS", "JavaScript URI", "strong",
       r"(?:href|src|action|formaction|data)\s{0,3}=\s{0,3}['\"]?\s{0,3}(?:javascript|vbscript):"
       r"|^\s{0,3}javascript:\s{0,3}\S"),
    _r("X004", "XSS", "Attribute Breakout", "strong", r"['\"]\s{0,3}/?>\s{0,3}<\s{0,3}[a-z]"),
    _r("X101", "XSS", "DOM XSS Sink/Source", "weak",
       r"\b(?:innerHTML|outerHTML|document\.write(?:ln)?|location\.(?:hash|search))\b|\beval\s{0,3}\("),
    _r("X102", "XSS", "Cookie Theft", "weak", r"\bdocument\.cookie\b"),
    _r("X103", "XSS", "Dialog Probe", "weak", r"\b(?:alert|confirm|prompt)\s{0,3}(?:\(|`)"),
)

# Whitelist CỐ Ý rất hẹp: số, UUID, email. Không whitelist "câu chữ bình thường".
_WHITELIST = re.compile(
    r"\d{1,19}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,63}){1,4}",
    re.I)


def is_whitelisted(original: str) -> bool:
    return bool(_WHITELIST.fullmatch(original))


def scan(text: str, squashed: str) -> list[Hit]:
    hits = []
    for rule in RULES:
        match = rule.pattern.search(text)
        if match:
            hits.append(Hit(rule, match.start(), match.end()))
        elif squashed != text and rule.pattern.search(squashed):
            hits.append(Hit(rule, -1, -1))
    return hits
