"""The source facts of a CVE record that the MISP -> Neo4j sync lifts onto the CVE node (2026-11-28).

Since 2026-11-07 MISP holds, in the ``NVD_META`` block of a CVE attribute, facts the NVD and CISA KEV records give
beyond the ResilMesh lists (``misp_writer.NVD_META_SOURCE_TEXT_KEYS``). The sync reads them through these functions
and the CVE writers of ``neo4j_client`` put them on the node under an owner rule (docs/KNOWLEDGE_GRAPH.md):

- NVD's record: its analysis state (``nvd_vuln_status``); the reference URLs tagged ``Exploit``, ``Patch`` and
  ``Vendor Advisory`` / ``Third Party Advisory`` (``exploit_urls``, ``patch_urls``, ``advisory_urls``, at most
  ``TAGGED_URLS_CAP`` each, with a ``<list>_truncated`` flag); every reference URL ranked by its tags
  (``reference_urls``, at most ``REFERENCE_URLS_CAP``, with ``reference_urls_truncated``); the CNA's vendor and
  product names (``cna_vendors``, ``cna_products``); who scored each CVSS payload (``cvss_scorers``);
- CISA KEV's record: ``shortDescription`` (``cisa_short_description``, capped at
  ``text_caps.CISA_SHORT_DESCRIPTION_CAP``), the notes (``cisa_notes``, capped at ``text_caps.CISA_NOTES_CAP``
  after a ``;``), each with a ``_truncated`` flag, the CWE ids (``cisa_cwes``), the forensic-triage flag
  (``cisa_forensic_triage``) and the vendor and product (``cisa_vendor_project``, ``cisa_product``);
- the names of a record's CWE ids (``cwe_names``, ``record_cwe_names``).

MISP is an input boundary: every function re-checks the shapes it reads and never raises. A value over its bound is
left out whole, never cut (a cut URL is a broken link, a cut name names something else), and counted: each function
returns its values together with the number of values it left out per field (``skipped``), which the sync adds up
and reports once per run. The bounds are the MISP writer's own (``misp_writer``), so a value MISP holds is never
left out, except the display bounds of the URLs (``URL_MAX_CHARS``) and of the lists.

Logs, where a caller writes them, carry ids, lengths and counts only (C10). Standard library, ``text_caps`` and
``cwe_names`` only.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import cwe_names as _cwe_names
from text_caps import CISA_NOTES_CAP, CISA_SHORT_DESCRIPTION_CAP, cap_at_separator, cap_text

# A reference URL longer than this is left out of every list, never cut (C3; 7 of the iMac MISP's NVD references
# on 2026-11-28, the longest 1,585 characters, 5 of them tagged Broken Link).
URL_MAX_CHARS = 500
TAGGED_URLS_CAP = 5
REFERENCE_URLS_CAP = 10
# The writer's bounds (``misp_writer._MAX_META_AFFECTED_PAIRS`` / ``_NAME_CHARS``): 20 pairs, names up to 256.
CNA_NAMES_CAP = 20
CNA_NAME_MAX_CHARS = 256
# Placeholders a CNA writes where it names no vendor or product (``nvd_collector.AFFECTED_PLACEHOLDERS``).
CNA_PLACEHOLDERS = frozenset({"n/a", "unknown", "*", "-"})
NVD_VULN_STATUS_MAX_CHARS = 32
SCORED_BY_MAX_CHARS = 128
SCORE_TYPE_MAX_CHARS = 32
CISA_CWES_CAP = 50
CISA_CWE_MAX_CHARS = 16
CISA_FORENSIC_TRIAGE_MAX_CHARS = 16
CISA_NAME_MAX_CHARS = 255
CWE_NAMES_CAP = 50
CWE_NAME_MAX_CHARS = 300
# KEV's notes are parts separated by ``;`` (CISA's links, then "https://nvd.nist.gov/vuln/detail/CVE-...").
CISA_NOTES_SEPARATOR = ";"

# The reference tags of the tagged lists.
EXPLOIT_TAG = "Exploit"
PATCH_TAG = "Patch"
VENDOR_ADVISORY_TAG = "Vendor Advisory"
THIRD_PARTY_ADVISORY_TAG = "Third Party Advisory"
BROKEN_LINK_TAG = "Broken Link"
# ``ordered_reference_urls``: a URL ranks by its best tag; a URL tagged Broken Link always ranks last.
_TAG_RANKS = {EXPLOIT_TAG: 0, PATCH_TAG: 1, VENDOR_ADVISORY_TAG: 2, "Mitigation": 3, THIRD_PARTY_ADVISORY_TAG: 4}
_OTHER_TAG_RANK = 5
_UNTAGGED_RANK = 6
_BROKEN_LINK_RANK = 7

# The CVSS payload keys of a record (``NVD_META``), in ``merge_cve``'s order.
CVSS_PAYLOAD_KEYS = ("cvss_v40_data", "cvss_v31_data", "cvss_v30_data", "cvss_v2_data")

# Item keys of the NVD record's facts (all None when the record carries none).
NVD_FACT_KEYS = (
    "nvd_vuln_status",
    "exploit_urls",
    "exploit_urls_truncated",
    "patch_urls",
    "patch_urls_truncated",
    "advisory_urls",
    "advisory_urls_truncated",
    "reference_urls_truncated",
    "cna_vendors",
    "cna_products",
)
# Item keys of the KEV record's facts.
KEV_FACT_KEYS = (
    "cisa_short_description",
    "cisa_short_description_truncated",
    "cisa_notes",
    "cisa_notes_truncated",
    "cisa_cwes",
    "cisa_forensic_triage",
    "cisa_vendor_project",
    "cisa_product",
)
# Every item key these functions produce, plus the record flag ``kev_record`` and ``cvss_scorers`` (B59): the
# writers leave them out of ``SOURCED_FROM.raw_data`` (the node holds them, MISP the source). ``reference_urls`` is
# not one of them: it was in ``raw_data`` before and stays.
CVE_SOURCE_FACT_KEYS = frozenset(NVD_FACT_KEYS + KEV_FACT_KEYS + ("cwe_names", "kev_record", "cvss_scorers"))

Skipped = Dict[str, int]
Reference = Tuple[str, Tuple[str, ...]]


def _add(skipped: Skipped, field: str, n: int = 1) -> None:
    if n:
        skipped[field] = skipped.get(field, 0) + n


def _short_string(value: Any, max_chars: int) -> Tuple[Optional[str], bool]:
    """``(value trimmed, False)`` for a non-empty string of at most ``max_chars``; ``(None, True)`` for a longer one
    (left out, counted); ``(None, False)`` for anything else."""
    if not isinstance(value, str) or not value.strip():
        return None, False
    value = value.strip()
    if len(value) > max_chars:
        return None, True
    return value, False


# ------------------------------------------------------------------------------------------------ NVD references
def references(meta: Any) -> Tuple[Optional[List[Reference]], Skipped]:
    """``NVD_META.references`` as ``[(url, tags)]`` in MISP's order, each URL once (a URL listed again adds the tags
    it lacked); None when the block has no ``references`` list (a block written before 2026-11-07, or a record
    without references). An entry that is no ``{"url": str}`` is left out and counted (``references``)."""
    skipped: Skipped = {}
    refs = meta.get("references") if isinstance(meta, Mapping) else None
    if not isinstance(refs, list):
        return None, skipped
    order: List[str] = []
    tags_of: Dict[str, List[str]] = {}
    for entry in refs:
        url = entry.get("url") if isinstance(entry, Mapping) else None
        if not isinstance(url, str) or not url.strip():
            _add(skipped, "references")
            continue
        url = url.strip()
        if url not in tags_of:
            order.append(url)
            tags_of[url] = []
        tags = entry.get("tags")
        for tag in tags if isinstance(tags, list) else []:
            if isinstance(tag, str) and tag.strip() and tag.strip() not in tags_of[url]:
                tags_of[url].append(tag.strip())
    return [(url, tuple(tags_of[url])) for url in order], skipped


def tagged_urls(
    refs: Sequence[Reference], tags: Sequence[str], cap: int = TAGGED_URLS_CAP
) -> Tuple[List[str], bool, int]:
    """``(urls, truncated, skipped)``: the URLs of ``refs`` tagged with one of ``tags``, those of the first tag
    first, each group in ``refs``' order, each URL once, at most ``cap``. A URL tagged ``Broken Link`` is left out,
    and so is a URL over ``URL_MAX_CHARS`` (counted in ``skipped``, never cut). ``truncated``: more such URLs exist
    than the cap keeps."""
    out: List[str] = []
    overlong: set = set()  # a URL listed under two of the tags is one value left out
    for tag in tags:
        for url, url_tags in refs:
            if tag not in url_tags or BROKEN_LINK_TAG in url_tags or url in out:
                continue
            if len(url) > URL_MAX_CHARS:
                overlong.add(url)
                continue
            out.append(url)
    return out[:cap], len(out) > cap, len(overlong)


def tagged_url_lists(refs: Optional[Sequence[Reference]]) -> Tuple[Dict[str, Any], Skipped]:
    """The three tagged lists of an NVD record and their flags: ``exploit_urls`` (tag ``Exploit``),
    ``patch_urls`` (``Patch``) and ``advisory_urls`` (``Vendor Advisory`` first, then ``Third Party Advisory``),
    each at most ``TAGGED_URLS_CAP``, with ``<list>_truncated``. A list the record does not fill is None and so is
    its flag; without ``references`` every value is None."""
    values: Dict[str, Any] = {}
    skipped: Skipped = {}
    for field, tags in (
        ("exploit_urls", (EXPLOIT_TAG,)),
        ("patch_urls", (PATCH_TAG,)),
        ("advisory_urls", (VENDOR_ADVISORY_TAG, THIRD_PARTY_ADVISORY_TAG)),
    ):
        urls, truncated, n = tagged_urls(refs or [], tags) if refs else ([], False, 0)
        _add(skipped, field, n)
        values[field] = urls or None
        values[f"{field}_truncated"] = truncated if urls else None
    return values, skipped


def _rank(tags: Sequence[str]) -> int:
    if BROKEN_LINK_TAG in tags:
        return _BROKEN_LINK_RANK
    if not tags:
        return _UNTAGGED_RANK
    return min(_TAG_RANKS.get(tag, _OTHER_TAG_RANK) for tag in tags)


def _distinct_urls(values: Any) -> Tuple[List[str], int]:
    """``(urls, skipped)``: the URL strings of a ``reference_urls`` list, trimmed, de-duplicated in order; a URL over
    ``URL_MAX_CHARS`` is left out and counted once (``skipped``), never cut; anything else is ignored."""
    out: List[str] = []
    overlong: set = set()
    for url in values if isinstance(values, list) else []:
        if not isinstance(url, str) or not url.strip() or url.strip() in out:
            continue
        if len(url.strip()) > URL_MAX_CHARS:
            overlong.add(url.strip())
            continue
        out.append(url.strip())
    return out, len(overlong)


def ordered_reference_urls(
    refs: Optional[Sequence[Reference]], legacy: Any, cap: int = REFERENCE_URLS_CAP
) -> Tuple[List[str], Optional[bool], int]:
    """``(urls, truncated, skipped)``: an NVD record's reference URLs, ranked Exploit, Patch, Vendor Advisory,
    Mitigation, Third Party Advisory, other tagged, untagged, and Broken Link last (a URL by its best tag, a URL
    tagged Broken Link always last), stable within a rank, at most ``cap``. A URL over ``URL_MAX_CHARS`` is left out
    (``skipped``), never cut. ``truncated``: more URLs than the cap keeps.

    Without ``references`` (``refs`` None: a block written before 2026-11-07) the record's ``reference_urls``
    (``legacy``), de-duplicated in order. The collector kept the first ``REFERENCE_URLS_CAP`` of NVD's references
    there, without de-duplicating them, so a legacy list of that many raw entries may have been cut upstream:
    ``truncated`` is then None (unknown), unless more distinct URLs remain than the cap keeps (True); a shorter
    legacy list is whole (False)."""
    skipped = 0
    if refs is None:
        out, skipped = _distinct_urls(legacy)
        if len(out) > cap:
            return out[:cap], True, skipped
        if isinstance(legacy, list) and len(legacy) >= REFERENCE_URLS_CAP:
            return out, None, skipped
        return out, False, skipped
    ranked: List[Tuple[int, int, str]] = []
    for index, (url, tags) in enumerate(refs):
        if len(url) > URL_MAX_CHARS:
            skipped += 1
            continue
        ranked.append((_rank(tags), index, url))
    ranked.sort()
    urls = [url for _, _, url in ranked]
    return urls[:cap], len(urls) > cap, skipped


def record_reference_urls(values: Any) -> Tuple[List[str], int]:
    """``(urls, skipped)``: the ``reference_urls`` of a record other than NVD's (a CISA ICS record: the URLs of the
    advisories that name the CVE), within the bound of NVD's (``ordered_reference_urls``' fallback): de-duplicated
    in order, a URL over ``URL_MAX_CHARS`` left out, at most ``REFERENCE_URLS_CAP``. ``skipped`` counts every URL
    left out; MISP keeps the whole list. Such a record gives no ``reference_urls_truncated`` (an NVD-only fact)."""
    out, skipped = _distinct_urls(values)
    return out[:REFERENCE_URLS_CAP], skipped + max(0, len(out) - REFERENCE_URLS_CAP)


# ------------------------------------------------------------------------------------------------ NVD, other facts
def cna_names(affected: Any, field: str) -> Tuple[Optional[List[str]], int]:
    """``(names, skipped)``: the distinct ``field`` (``"vendor"`` or ``"product"``) names of ``NVD_META.affected``
    (the CNA's pairs), placeholders (``CNA_PLACEHOLDERS``, as the collector drops them) left out, a name over
    ``CNA_NAME_MAX_CHARS`` left out and counted, de-duplicated without regard to case (the first spelling kept), at
    most ``CNA_NAMES_CAP`` (the rest counted). None without a name."""
    if field not in ("vendor", "product"):
        raise ValueError(f"cna_names: field must be 'vendor' or 'product', not {field!r}")
    out: List[str] = []
    seen: set = set()
    skipped = 0
    for pair in affected if isinstance(affected, list) else []:
        value = pair.get(field) if isinstance(pair, Mapping) else None
        if not isinstance(value, str) or not value.strip():
            continue
        name = value.strip()
        if name.lower() in CNA_PLACEHOLDERS:
            continue
        if len(name) > CNA_NAME_MAX_CHARS:
            skipped += 1
            continue
        if name.casefold() in seen:
            continue
        seen.add(name.casefold())
        out.append(name)
    if len(out) > CNA_NAMES_CAP:
        skipped += len(out) - CNA_NAMES_CAP
        out = out[:CNA_NAMES_CAP]
    return out or None, skipped


def nvd_vuln_status(meta: Any) -> Tuple[Optional[str], Skipped]:
    """NVD's analysis state (``NVD_META.nvd_vuln_status``: ``Analyzed``, ``Deferred``, ...), at most
    ``NVD_VULN_STATUS_MAX_CHARS``; None without one."""
    skipped: Skipped = {}
    value, over = _short_string(
        meta.get("nvd_vuln_status") if isinstance(meta, Mapping) else None, NVD_VULN_STATUS_MAX_CHARS
    )
    if over:
        _add(skipped, "nvd_vuln_status")
    return value, skipped


def cvss_scorers(meta: Any, payload_keys: Iterable[str]) -> Tuple[Dict[str, Dict[str, Optional[str]]], Skipped]:
    """``{payload key: {"scored_by", "score_type"}}`` from ``NVD_META.cvss_scorers``, only for the keys of
    ``payload_keys`` (the CVSS payloads the record carries, validated): who scored the metric (an e-mail or a UUID,
    at most ``SCORED_BY_MAX_CHARS``) and NVD's type for it (``Primary`` / ``Secondary``, at most
    ``SCORE_TYPE_MAX_CHARS``). An entry with neither is left out; a missing one of the two is None."""
    skipped: Skipped = {}
    out: Dict[str, Dict[str, Optional[str]]] = {}
    block = meta.get("cvss_scorers") if isinstance(meta, Mapping) else None
    if not isinstance(block, Mapping):
        return out, skipped
    for key in payload_keys:
        if key not in CVSS_PAYLOAD_KEYS:
            continue
        entry = block.get(key)
        if not isinstance(entry, Mapping):
            continue
        scored_by, over_by = _short_string(entry.get("scored_by"), SCORED_BY_MAX_CHARS)
        score_type, over_type = _short_string(entry.get("score_type"), SCORE_TYPE_MAX_CHARS)
        if over_by:
            _add(skipped, "scored_by")
        if over_type:
            _add(skipped, "score_type")
        if scored_by is not None or score_type is not None:
            out[key] = {"scored_by": scored_by, "score_type": score_type}
    return out, skipped


def nvd_facts(meta: Any) -> Tuple[Dict[str, Any], List[str], Skipped]:
    """``(facts, reference_urls, skipped)`` of an NVD record's ``NVD_META``: the ``NVD_FACT_KEYS`` (each None when the
    record gives none) and the record's ranked ``reference_urls`` (``ordered_reference_urls``; its flag is
    ``reference_urls_truncated`` among the facts)."""
    skipped: Skipped = {}
    meta = meta if isinstance(meta, Mapping) else {}
    facts: Dict[str, Any] = {}
    status, s = nvd_vuln_status(meta)
    facts["nvd_vuln_status"] = status
    _merge(skipped, s)
    refs, s = references(meta)
    _merge(skipped, s)
    lists, s = tagged_url_lists(refs)
    facts.update(lists)
    _merge(skipped, s)
    urls, truncated, n = ordered_reference_urls(refs, meta.get("reference_urls"))
    _add(skipped, "reference_urls", n)
    facts["reference_urls_truncated"] = truncated if urls else None
    for field, key in (("vendor", "cna_vendors"), ("product", "cna_products")):
        names, n = cna_names(meta.get("affected"), field)
        facts[key] = names
        _add(skipped, key, n)
    return facts, urls, skipped


# ------------------------------------------------------------------------------------------------ KEV
def kev_facts(meta: Any) -> Tuple[Dict[str, Any], Skipped]:
    """The ``KEV_FACT_KEYS`` of a CISA KEV record's ``NVD_META``:

    - ``cisa_short_description`` and its flag: ``text_caps.cap_text(description, CISA_SHORT_DESCRIPTION_CAP)``,
      without the emphasis or older-cut steps (KEV's text is plain);
    - ``cisa_notes`` and its flag: ``text_caps.cap_at_separator(cisa_notes, CISA_NOTES_CAP, ";")``;
    - ``cisa_cwes``: the CWE ids, each at most ``CISA_CWE_MAX_CHARS``, at most ``CISA_CWES_CAP``;
    - ``cisa_forensic_triage``: ``Yes`` / ``No`` as CISA writes it, at most ``CISA_FORENSIC_TRIAGE_MAX_CHARS``;
    - ``cisa_vendor_project``, ``cisa_product``: ``vendor`` and ``product``, whole, at most ``CISA_NAME_MAX_CHARS``.

    An empty text gives None for both the text and its flag; a text whose first word is longer than its cap gives
    None with the flag True (nothing kept; counted). Values left out are counted per field."""
    skipped: Skipped = {}
    meta = meta if isinstance(meta, Mapping) else {}
    facts: Dict[str, Any] = {}
    for field, raw, cut in (
        ("cisa_short_description", meta.get("description"), lambda t: cap_text(t, CISA_SHORT_DESCRIPTION_CAP)),
        ("cisa_notes", meta.get("cisa_notes"), lambda t: cap_at_separator(t, CISA_NOTES_CAP, CISA_NOTES_SEPARATOR)),
    ):
        if not isinstance(raw, str) or not raw.strip():
            facts[field], facts[f"{field}_truncated"] = None, None
            continue
        text, truncated, _full = cut(raw.strip())
        if not text:
            _add(skipped, field)
        facts[field] = text or None
        facts[f"{field}_truncated"] = bool(truncated)
    cwes: List[str] = []
    raw_cwes = meta.get("cisa_cwes")
    for value in raw_cwes if isinstance(raw_cwes, list) else []:
        cwe, over = _short_string(value, CISA_CWE_MAX_CHARS)
        if over:
            _add(skipped, "cisa_cwes")
        elif cwe is not None and cwe not in cwes:
            cwes.append(cwe)
    if len(cwes) > CISA_CWES_CAP:
        _add(skipped, "cisa_cwes", len(cwes) - CISA_CWES_CAP)
        cwes = cwes[:CISA_CWES_CAP]
    facts["cisa_cwes"] = cwes or None
    for field, raw, bound in (
        ("cisa_forensic_triage", meta.get("cisa_forensic_triage"), CISA_FORENSIC_TRIAGE_MAX_CHARS),
        ("cisa_vendor_project", meta.get("vendor"), CISA_NAME_MAX_CHARS),
        ("cisa_product", meta.get("product"), CISA_NAME_MAX_CHARS),
    ):
        value, over = _short_string(raw, bound)
        if over:
            _add(skipped, field)
        facts[field] = value
    return facts, skipped


# ------------------------------------------------------------------------------------------------ CWE names
def clean_cwe(cwe: Any) -> List[str]:
    """A record's ``cwe`` list in the form ``neo4j_client._cve_node_props`` writes it to the node: every entry but
    None and ``""`` as a string, in order; ``[]`` for anything that is not a list."""
    return [str(x) for x in cwe if x is not None and str(x) != ""] if isinstance(cwe, list) else []


def record_cwe_names(meta: Any, cwe: Sequence[str], nvd_record: bool) -> Tuple[Optional[List[str]], Skipped]:
    """The names of a record's own ``cwe`` ids (B50): for NVD's record, ``NVD_META.cwe_names`` when the block holds
    that list, else the pinned MITRE list (``cwe_names.cwe_names``); for any other record (CISA ICS), the pinned list.
    None when the record has no ``cwe`` or none of its ids is named (NVD's placeholders ``NVD-CWE-noinfo`` and
    ``NVD-CWE-Other``, an id newer than the list): the writers then remove the names. Each name at most
    ``CWE_NAME_MAX_CHARS``, at most ``CWE_NAMES_CAP`` (the writer's bounds; the rest counted)."""
    skipped: Skipped = {}
    if not cwe:
        return None, skipped
    stored = meta.get("cwe_names") if (nvd_record and isinstance(meta, Mapping)) else None
    if isinstance(stored, list):
        names: List[str] = []
        for value in stored:
            name, over = _short_string(value, CWE_NAME_MAX_CHARS)
            if over:
                _add(skipped, "cwe_names")
            elif name is not None and name not in names:
                names.append(name)
    else:
        names = _cwe_names.cwe_names(cwe)
    if len(names) > CWE_NAMES_CAP:
        _add(skipped, "cwe_names", len(names) - CWE_NAMES_CAP)
        names = names[:CWE_NAMES_CAP]
    return names or None, skipped


def _merge(into: Skipped, other: Mapping[str, int]) -> None:
    for field, n in other.items():
        _add(into, field, n)


def merge_skipped(into: Skipped, other: Mapping[str, int]) -> Skipped:
    """``into`` with ``other``'s counts added (both ``{field: count}``); returns ``into``."""
    _merge(into, other)
    return into


__all__ = [
    "CVE_SOURCE_FACT_KEYS",
    "KEV_FACT_KEYS",
    "NVD_FACT_KEYS",
    "clean_cwe",
    "cna_names",
    "cvss_scorers",
    "kev_facts",
    "merge_skipped",
    "nvd_facts",
    "nvd_vuln_status",
    "ordered_reference_urls",
    "record_cwe_names",
    "references",
    "tagged_url_lists",
    "tagged_urls",
]
