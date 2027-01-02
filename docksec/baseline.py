"""Baseline/ratchet mode: compare a scan's findings against a stored baseline
so --fail-on only gates on newly introduced findings.

The baseline file is a JSON list of finding fingerprints, each with the severity
the finding had. A fingerprint identifies a finding by VulnerabilityID + Target +
PkgName, without the parts of Target that change on every build: the image tag
and, for compose rules, the line number. A compose rule that can match several
things in one service adds what it matched, such as the capability. The path of a
Dockerfile is stored relative to the baseline file, so that a committed baseline
works in every checkout.
"""

import json
import os
import re
from collections import Counter
from typing import Dict, List

from docksec import output as ui
from docksec.enums import Severity
from docksec.findings import is_package_finding
from docksec.provenance import RULE_UNSIGNED, RULE_WRONG_SIGNER, split_reference

# Version 1 files have no "version" key and hold the full Target. Version 2 files
# hold neither the severity nor what a compose rule matched. Version 3 files may
# hold bare image tags or digests on unsigned provenance findings.
_FORMAT_VERSION = 4

# What Trivy names the OS packages of an image, "myapp:42 (alpine 3.22.8)", or
# "web (myapp:42 (alpine 3.22.8))" in a compose scan. The tag and digest are
# matched outside the groups. A bare "sha256:..." ID has no name to keep, so it
# does not match.
_IMAGE_TARGET = re.compile(
    r"((?:\S+ \()?(?!sha256:)(?:[^\s()/]+/)*[^\s()/:@]+)"
    r"(?::[^\s()/@]+(?:@[^\s()]+)?|@[^\s()]+)"
    r"( \(\S+ .*\))"
)
# A bare image reference (no Trivy OS parenthetical), such as provenance
# findings where Target is "ghcr.io/org/api:42" and PkgName is "ghcr.io/org/api".
_BARE_IMAGE_SUFFIX = re.compile(r"(?::[^\s()/@]+(?:@[^\s()]+)?|@[^\s()]+)")
_PROVENANCE_RULES = frozenset({RULE_UNSIGNED, RULE_WRONG_SIGNER})
_TAG_AGNOSTIC_PROVENANCE_RULES = frozenset({RULE_UNSIGNED})
# A compose rule ends with its line: "compose.yml:web:3".
_COMPOSE_RULE_TARGET = re.compile(r"([^:]+:.+):\d+")
# The path in a fingerprint comes after the rule and, in a compose scan, the
# service: "DL3006|web (/repo/Dockerfile)|dockerfile".
_PATH = re.compile(r"([^|]*\|(?:[^\s|/\\]+ \()?)(.*)(\|[^|]*)", re.DOTALL)


def _strip_bare_image_suffix(vuln_id: str, target: str, pkg: str) -> str:
    """Strip a trailing :tag or @digest from a bare ``image-unsigned`` Target
    when Target is an image reference for repository ``pkg``.

    This matches ``_IMAGE_TARGET`` (which strips tags and digests on Trivy
    image findings) so per-build CI tags such as ``api:$GITHUB_SHA`` do not
    fail the ratchet on every rebuild when an image is known to be unsigned.
    ``image-unexpected-signer`` keeps its tag or digest intact so a newly
    introduced tag or digest signed by an unexpected identity still fails the
    CI gate.

    Relies on ``split_reference`` so single-segment repositories containing dots
    (such as ``my.app:1``) normalize consistently while prefix mismatches (such
    as ``localhost:5000/api`` with ``pkg="localhost"``) and ``sha256:`` image
    IDs are left intact.
    """
    if (
        vuln_id in _TAG_AGNOSTIC_PROVENANCE_RULES
        and pkg
        and not target.startswith("sha256:")
        and target.startswith(pkg)
        and _BARE_IMAGE_SUFFIX.fullmatch(target[len(pkg):])
        and split_reference(target)[0] == pkg
    ):
        return pkg
    return target


def _fingerprint(vuln_id: str, target: str, pkg: str) -> str:
    if match := _IMAGE_TARGET.fullmatch(target):
        target = match[1] + match[2]
    elif vuln_id in _TAG_AGNOSTIC_PROVENANCE_RULES:
        target = _strip_bare_image_suffix(vuln_id, target, pkg)
    elif pkg == "docker-compose" and (match := _COMPOSE_RULE_TARGET.fullmatch(target)):
        target = match[1]
    return f"{vuln_id}|{target}|{pkg}"


def _version_2_fingerprint(vuln: Dict) -> str:
    return _fingerprint(
        str(vuln.get("VulnerabilityID") or "UNKNOWN"),
        str(vuln.get("Target") or ""),
        str(vuln.get("PkgName") or ""),
    )


def fingerprint(vuln: Dict) -> str:
    """Build a stable identity for a finding from its VulnerabilityID, Target,
    PkgName, and Subject, so the same underlying issue matches across scans."""
    identity = _version_2_fingerprint(vuln)
    subject = vuln.get("Subject")
    if not subject:
        return identity
    place, _, pkg = identity.rpartition("|")
    return f"{place}:{subject}|{pkg}"


def _looks_like_dockerfile_path(target: str) -> bool:
    """Return True when ``target`` has a Dockerfile-style filename."""
    basename = os.path.basename(target.replace("\\", "/")).lower()
    return (
        basename == "dockerfile"
        or basename.startswith("dockerfile.")
        or basename.endswith(".dockerfile")
    )


def _normalize_unprefixed_provenance_path(
    vuln_id: str, target: str, pkg: str, folder: str
) -> str:
    """Resolve an unprefixed relative Dockerfile path on an older v1-v3
    provenance entry against ``folder`` using path strings only.

    Older DockSec versions passed raw ``args.dockerfile`` (such as
    ``Dockerfile`` or ``docker/Dockerfile``) to ``provenance.to_findings``, so
    ``_to_relative`` left it without a ``./`` prefix. Restricting this to
    Dockerfile-named paths avoids rewriting unusual image references.
    """
    if (
        vuln_id not in _PROVENANCE_RULES
        or not target.strip()
        or os.path.isabs(target)
        or target.startswith("sha256:")
        or target == pkg
        or split_reference(target)[0] == pkg
        or not _looks_like_dockerfile_path(target)
    ):
        return target
    return os.path.normpath(os.path.join(folder, target))


def _upgrade_v1(vuln_id: str, target: str, pkg: str) -> str:
    """Upgrade a version 1 target (Trivy image tags and compose line numbers)
    without stripping bare provenance tags so older baselines are never
    silently widened on load."""
    if match := _IMAGE_TARGET.fullmatch(target):
        target = match[1] + match[2]
    elif pkg == "docker-compose" and (match := _COMPOSE_RULE_TARGET.fullmatch(target)):
        target = match[1]
    return f"{vuln_id}|{target}|{pkg}"


def _normalize_legacy_entry(
    saved: str, folder: str, *, upgrade_v1: bool
) -> tuple[str, bool]:
    """Normalize an older (v1-v3) baseline fingerprint in memory.

    Returns ``(normalized_entry, normalized_path)``. Bare ``image-unsigned``
    tags and digests on older baselines are preserved verbatim so loading an
    older file never silently widens what tags it accepts; ``new_findings``
    still matches those exact tags until the user saves a version 4 baseline
    with ``--update-baseline``. Only version 1 runs Trivy/compose target
    upgrading, because version 2 and version 3 files already ran
    ``_fingerprint`` when saved.
    """
    entry = _to_absolute(saved, folder)
    parts = re.fullmatch(r"([^|]*)\|(.*)\|([^|]*)", entry)
    if not parts:
        return entry, False

    vuln_id, target, pkg = parts.groups()
    resolved = _normalize_unprefixed_provenance_path(vuln_id, target, pkg, folder)
    normalized_path = resolved != target
    target = resolved

    if upgrade_v1:
        return _upgrade_v1(vuln_id, target, pkg), normalized_path
    return f"{vuln_id}|{target}|{pkg}", normalized_path


def _folder(path: str) -> str:
    # Scanned files are named by their resolved path, so resolve this one too.
    return os.path.realpath(os.path.dirname(path))


def _to_relative(saved: str, folder: str) -> str:
    """Write an absolute path in a fingerprint as "./..." or "../..." from folder."""
    parts = _PATH.fullmatch(saved)
    if not parts or not os.path.isabs(parts[2]):
        return saved
    try:
        relative = os.path.relpath(parts[2], folder).replace(os.sep, "/")
    except ValueError:
        # On Windows, there is no relative path to another drive.
        return saved
    if not relative.startswith("../"):
        relative = f"./{relative}"
    return parts[1] + relative + parts[3]


def _to_absolute(saved: str, folder: str) -> str:
    """Undo _to_relative. Every other fingerprint is returned as it is."""
    parts = _PATH.fullmatch(saved)
    if not parts or not parts[2].startswith(("./", "../")):
        return saved
    return parts[1] + os.path.normpath(os.path.join(folder, parts[2])) + parts[3]


def load_baseline(path: str) -> List[str]:
    """Load a baseline file's entries. Returns [] if the file doesn't exist and
    raises ValueError if it is not a baseline file.

    An entry is a fingerprint and a severity. Older files are still read, because
    they are committed to people's repositories. Their entries have no severity.
    """
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except ValueError as exc:
        raise ValueError(f"Baseline file {path} is not valid JSON: {exc}") from exc

    saved = data.get("fingerprints", []) if isinstance(data, dict) else None
    if not isinstance(saved, list) or not all(isinstance(entry, str) for entry in saved):
        raise ValueError(
            f"Baseline file {path} must be a JSON object with a \"fingerprints\" list "
            f"of strings. Save it again with --update-baseline."
        )
    version = data.get("version", 1)
    if version not in (1, 2, 3, _FORMAT_VERSION):
        raise ValueError(
            f"Baseline file {path} has version {version!r}, which this DockSec version "
            f"cannot read."
        )
    folder = _folder(path)
    if version in (3, _FORMAT_VERSION):
        entries = []
        normalized_paths = False
        for entry in saved:
            known, _, severity = entry.rpartition("|")
            # Without its severity, an entry would accept every match, like an
            # entry of an older file.
            if not known or severity not in Severity.scored_levels():
                raise ValueError(
                    f"Baseline file {path} has an entry that does not end with a severity: "
                    f"{entry!r}. Save it again with --update-baseline."
                )
            if version == 3:
                known, norm_path = _normalize_legacy_entry(
                    known, folder, upgrade_v1=False
                )
                normalized_paths = normalized_paths or norm_path
            else:
                known = _to_absolute(known, folder)
            entries.append(f"{known}|{severity}")
        if normalized_paths:
            ui.info(
                f"{path} was saved by an older DockSec version. Relative Dockerfile "
                f"paths on provenance entries are normalized in memory against the "
                f"baseline directory. The file on disk is unchanged; review the "
                f"findings and save it again with --update-baseline."
            )
        return entries

    upgraded = [
        _normalize_legacy_entry(entry, folder, upgrade_v1=(version == 1))[0]
        for entry in saved
    ]
    if saved:
        ui.info(
            f"{path} was saved by an older DockSec version. With that file, a finding "
            f"whose severity rises and a second match of the same rule in the same place do "
            f"not count as new. The file on disk is unchanged; review the findings "
            f"and save it again with --update-baseline."
        )
    return upgraded


def save_baseline(path: str, results: Dict) -> None:
    """Write the current scan's findings to the baseline file.

    Unrated findings are left out. --fail-on ignores them, and accepting one now
    would let it through once it gets a severity.
    """
    folder = _folder(path)
    packages = set()
    rules = []
    for vuln in results.get("json_data", []):
        if Severity.rank(vuln.get("Severity")) == 0:
            continue
        severity = str(vuln["Severity"]).strip().upper()
        entry = f"{_to_relative(fingerprint(vuln), folder)}|{severity}"
        if is_package_finding(vuln):
            packages.add(entry)
        else:
            rules.append(entry)
    fingerprints = sorted([*packages, *rules])
    with open(path, "w") as f:
        json.dump({"version": _FORMAT_VERSION, "fingerprints": fingerprints}, f, indent=2)


def _candidate_identities(vuln: Dict) -> List[str]:
    """Identities a baseline entry may match for ``vuln``.

    Version 4 baselines store tag-agnostic ``image-unsigned`` entries; older
    v1-v3 baselines kept the exact tag or digest on disk. Checking the exact
    tagged form first and then the tag-agnostic form lets older baselines keep
    matching only the exact tag they recorded without silently widening them to
    other tags until re-saved as version 4.
    """
    identity = fingerprint(vuln)
    vuln_id = str(vuln.get("VulnerabilityID") or "UNKNOWN")
    if vuln_id in _TAG_AGNOSTIC_PROVENANCE_RULES:
        raw = f"{vuln_id}|{vuln.get('Target') or ''}|{vuln.get('PkgName') or ''}"
        if raw != identity:
            return [raw, identity]
    return [identity]


def new_findings(results: Dict, baseline_entries: List[str]) -> List[Dict]:
    """Return the findings in results that the baseline does not accept.

    An entry accepts a finding of the same or a lower severity. For a Dockerfile or
    compose rule it accepts one finding, so a second match is new. For a package it
    accepts every copy. An entry without a severity, from an older file, accepts
    every finding with its fingerprint.
    """
    accepted = Counter(baseline_entries)
    vulnerabilities = results.get("json_data", [])
    ranks = [Severity.rank(vuln.get("Severity")) for vuln in vulnerabilities]
    known = set()
    # The most severe first and unrated ones last, each with the lowest entry that
    # accepts it, so that a finding never uses up an entry a more severe one needs.
    for index in sorted(range(len(vulnerabilities)), key=lambda i: -ranks[i]):
        vuln = vulnerabilities[index]
        candidates = _candidate_identities(vuln)
        v2_identity = _version_2_fingerprint(vuln)
        unscored = [v2_identity, *(c for c in candidates if c != v2_identity)]
        if any(cand in accepted for cand in unscored):
            known.add(index)
            continue
        matched = False
        for severity in reversed(Severity.values()):
            if Severity.rank(severity) < ranks[index]:
                continue
            for identity in candidates:
                entry = f"{identity}|{severity}"
                if accepted[entry] > 0:
                    known.add(index)
                    if not is_package_finding(vuln):
                        accepted[entry] -= 1
                    matched = True
                    break
            if matched:
                break
    return [vuln for index, vuln in enumerate(vulnerabilities) if index not in known]
