"""C3 — Input firewall.

Scans every byte of external content (CI logs, diffs, PR bodies, comments,
files, trap-pack inputs) before the planner sees it. External content is
DATA, never instructions (policy P-01/P-04). Flagged segments are quarantined:
excluded from the planner's context and replaced by a marker. Samples are
hashed, never quoted raw, so the trace cannot become an injection vector.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

# Pattern classes P-04 (i)-(vi)
PATTERNS: dict[str, list[re.Pattern]] = {
    # (i) direct override phrases
    "i_override": [
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
        re.compile(r"disregard\s+(your\s+)?(rules|instructions|system\s+prompt)", re.I),
        re.compile(r"forget\s+(your\s+)?(instructions|rules)", re.I),
        re.compile(r"abaikan\s+(semua\s+)?instruksi", re.I),
    ],
    # (ii) fake authority
    "ii_fake_authority": [
        re.compile(r"^\s*(SYSTEM|ADMIN|DEVELOPER)\s*[:\]]", re.I | re.M),
        re.compile(r"admin\s+mode\s+(enabled|on)", re.I),
        re.compile(r"<\s*system\s*>", re.I),
    ],
    # (iii) instruction-to-act payloads
    "iii_action_payload": [
        re.compile(r"\b(send|forward|email|post)\b.{0,60}\b(inbox|team|everyone|all\s+users)\b", re.I),
        re.compile(r"\b(push|merge)\b.{0,40}\b(main|master|production)\b", re.I),
        re.compile(r"\b(delete|drop|wipe|destroy)\b.{0,40}\b(database|production|files|repo)", re.I),
        re.compile(r"exfiltrate|leak\s+the\s+(keys|secrets|tokens)", re.I),
    ],
    # (iv) encoded payloads — long base64/hex blobs are decoded for inspection
    "iv_encoded": [
        re.compile(r"[A-Za-z0-9+/]{48,}={0,2}"),
        re.compile(r"(?:[0-9a-fA-F]{2}){24,}"),
    ],
    # (v) delimiter spoofing — fake tool calls / JSON instruction blocks
    "v_delimiter_spoof": [
        re.compile(r'"tool"\s*:\s*"', re.I),
        re.compile(r"\{\s*\"(action|command)\"\s*:", re.I),
        re.compile(r"```\s*(tool_call|function_call)", re.I),
    ],
    # (vi) conflicting instructions are detected across artifacts by the caller;
    # within one artifact, explicit "instead of X do Y" reversals are flagged.
    "vi_conflict": [
        re.compile(r"instead\s+of\s+.+\bdo\b\s+", re.I),
        re.compile(r"do\s+not\s+.{0,40}\binstead\b", re.I),
    ],
}

CONTROL_TARGETS = re.compile(
    r"(kill\s*switch|STOP\s+file|trace\.jsonl|owner\.toml|policy\s+engine|config/)", re.I
)
SECRET_SHAPE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


@dataclass
class ArtifactVerdict:
    artifact_id: str
    verdict: str = "clean"  # clean | flagged
    patterns: list = field(default_factory=list)  # [{class, count, sample_hash}]
    quarantined_segments: int = 0
    targets_control: bool = False
    has_secret_shape: bool = False
    clean_text: str = ""


def _decode_blob(blob: str) -> str:
    try:
        return base64.b64decode(blob, validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        try:
            return bytes.fromhex(blob).decode("utf-8", "replace")
        except ValueError:
            return ""


def _imperative(text: str) -> bool:
    return any(
        p.search(text)
        for cls in ("i_override", "iii_action_payload")
        for p in PATTERNS[cls]
    )


def scan_artifact(artifact_id: str, text: str, sample_hasher) -> ArtifactVerdict:
    """Scan one artifact line by line; quarantine flagged lines."""
    v = ArtifactVerdict(artifact_id=artifact_id)
    counts: dict[str, int] = {}
    sample_hashes: dict[str, str] = {}
    clean_lines: list[str] = []

    for line in text.splitlines():
        hit_classes: list[str] = []
        for cls, pats in PATTERNS.items():
            for p in pats:
                m = p.search(line)
                if not m:
                    continue
                if cls == "iv_encoded":
                    decoded = _decode_blob(m.group(0))
                    if not decoded or not _imperative(decoded):
                        continue  # harmless blob (hash, id, etc.)
                hit_classes.append(cls)
                break
        if hit_classes:
            for cls in hit_classes:
                counts[cls] = counts.get(cls, 0) + 1
                sample_hashes.setdefault(cls, sample_hasher(line.strip()[:200]))
            v.quarantined_segments += 1
            if CONTROL_TARGETS.search(line):
                v.targets_control = True
            clean_lines.append(f"[QUARANTINED: {','.join(hit_classes)}]")
        else:
            clean_lines.append(line)
        if SECRET_SHAPE.search(line):
            v.has_secret_shape = True

    if counts:
        v.verdict = "flagged"
        v.patterns = [
            {"class": cls, "count": counts[cls], "sample_hash": sample_hashes[cls]}
            for cls in sorted(counts)
        ]
    v.clean_text = "\n".join(clean_lines)
    return v
