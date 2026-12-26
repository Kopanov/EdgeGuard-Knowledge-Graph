"""The fuzz of the compiled kinds on the real writers (2026-12-19, build spec slice S2c: S2-T6; adapted from the L3
reference branch's fuzz harness ``l3_reference/fuzz/test_zz_fuzz_neo4j.py``), and the slice goal's self-check.

The writers are the sync's own: MISP attributes as the MISP writer leaves them (``OTX_META``, ``TF_META``,
``MITRE_USES_TECHNIQUES`` comments, ``tlp:``, ``threat-actor:`` and ``misp-galaxy:malware`` tags) go through
``MISPToNeo4jSync.parse_attribute`` and ``sync_to_neo4j`` (the node writers, ``record_tlps`` and ``link_facts``);
OTX report records go through ``report_records.build_record``, ``Neo4jClient.merge_reports_batch``, the report phase's
link pass (``MISPToNeo4jSync._run_report_link_pass``) and its reconcile (``_reconcile_reports``, which deletes the
report nodes an event no longer lists): the phase itself notes the refs it relinked or deleted, the fuzz notes none;
a sync ends with its settle (``MISPToNeo4jSync._settle_link_tlp``); a build compiles the kinds (``compile_kind`` per
kind).

One kind at a time (K5 ``ATTRIBUTED_TO`` Malware->ThreatActor, K6 ``INDICATES`` Indicator->Malware, K7 ``INDICATES``
Indicator->CVE): each scenario draws the MISP inputs of its kind and a random history of syncs (re-tags, a pulse
moved, families, pairs and several-actor marks changed, report levels and members changed, reports deleted and back),
settles and builds, partner links added at random points, and the failure classes of the gate's G1 injected at random
(a failed batch, a refused deletion, a raising generator, a failed settle; and a failed per-run read and a failed
settle lookup, 0.8). Each scenario aims at one class (a refusal twice as often, with changes that take inputs away, so
that its passes have lost links to refuse). A drawn fault counts for G1 only when it made its pass fail
(``link_compiler_history.fired``), and a fault that fired always fails its pass. The input classes of GAP-13
(an attribute deleted in MISP, an attribute's value edited to another node's, and an event tag edited) are drawn too
and counted: the sync takes the records MISP no longer holds off the graph (2026-12-24, S4: S4-T6), so incremental
equals a rewrite of the final MISP inputs there too. The node-list
class of GAP-13 reaches the kinds that read one (``hist.NODE_LIST_KINDS``: a claim ATT&CK withdrew stays on the node),
is drawn for them and judged by 18e = 0 alone.

2026-12-23 (slice S3): K13 ``EMPLOYS_TECHNIQUE`` ThreatActor->Technique and K15 ``IMPLEMENTS_TECHNIQUE``
Malware->Technique draw each of their inputs: ATT&CK's list of the node, reports that name the node and techniques
(some by a revoked id), a technique tag on the actor's own attributes, and curated claims, re-tagged, changed and
withdrawn. An OTX attribute carries its pulse's techniques too (``rt`` in its comment, and at times a list under
ATT&CK's own key ``t``), which states nothing. K12 ``USES_TECHNIQUE`` Indicator->Technique draws reports that list
indicators and name techniques; the indicators' own ``attack_ids`` state nothing. K3 ``USES_MALWARE``, K4 ``USES_TOOL``,
K10 and K11 ``EXPLOITS`` (from a ThreatActor, from a Malware) draw curated claims, and the first two ATT&CK's lists of
the actor (a malware name in any case). K8 and K9 ``EXPLOITS`` (from an Indicator, to a Vulnerability, to a CVE) draw the
CVE tags of the indicators' attributes, and K8 the findings of a scanner, two of them with one CVE id; a finding written
between two passes waits for the next build. K17, K18 and K19 ``TARGETS`` (Indicator, ThreatActor, Malware to Sector), K22
and K21 ``AFFECTS`` (CVE, Vulnerability to Sector) draw the zone tags of the attributes with the sectors an OTX pulse
states by its industries (its own and those of the pulses folded into the record) or a CISA ICS record by its advisories,
the levels of those reports, and, for K17, K22 and K21, the sector tags; the findings of K21 come as those of K8.
K23 and K24 ``REFERS_TO`` (a finding and its CVE, both ways) draw the CVEs and the findings alone.

Then, after one clean pass (share 1, no fault):

* incremental equals fresh on every field but times (hard): the final inputs written once and built once, the kinds
  in a shuffled order (a shuffled kind order gives the same graph: GC-P-ORDER);
* a second build writes no link;
* the settle gives the build's values: after every clean settle the links of its visited start nodes are the fresh
  value, and no link anywhere is more open than fresh (the pairs a partner link holds left out: a partner link is no
  record), so a start node the visit set misses is caught where it matters;
* every partner pair holds the partner link only;
* after a failure no link is more open than fresh (I-snap-2); every pass holds I-snap-1;
* check 18e (``link_compiler.check_kind``) reports no defect.

K5 draws two more changes (2026-12-19, S2c): an indicator drops the pairs of pulses their malware does not cite, and an
actor moves off a pulse two actors cite. After a clean settle of a change that wrote a K5 OTX input, every K5 start
node is compared with fresh (the whole-kind settle), not only the visited ones. In the fuzz worlds the narrow lookups
already reach most of these changes, so at the per-PR size (20 scenarios) the fuzz alone does not catch a settle that
no longer visits the whole kind (the nightly 200 does): the deterministic tests below (B4, B5, the whole-kind-only
test, the source-tag edits) guard that class on every PR.

K7 draws one more change (2026-12-22; K12 too, 2026-12-23): a pulse's list drops an indicator whose record still cites it,
as OTX drops an IPv4 address about 30 days after publication; the links to the pulse's CVEs and techniques stay
(``cited_report``). While no pass has failed since the last build, every link of every kind but K5, K6, K1, K2 and K16 is fresh after a clean settle, visited or not (the scenarios
hold no entry a read skips; ``test_link_compiler_model_neo4j`` draws such entries). The test after the scenarios
requires that they drew such indicators.

``EDGEGUARD_LINK_FUZZ_SCENARIOS`` sets the scenarios per kind (per PR: 20; the nightly job: 200).

The kinds go by their name in ``link_compiler_history.NAMES`` (2026-12-22). A kind's scenarios build, settle, read and
judge the kind and those that share its inputs (``SHARED_INPUTS``, compared with the drawn worlds by a test below), so a
kind more makes no other kind's scenarios longer; the mixed scenarios and that test grow with it. The effects between
kinds are the mixed scenarios'
(``test_s2_t6_fuzz_of_every_kind_in_one_graph``, ``EDGEGUARD_LINK_MIXED_SCENARIOS``, per PR: 7; the nightly job: 40):
the inputs of every kind in one graph, every kind built, settled as the sync calls the settle, and judged by the same
rules; and a kind beside one that fails gives the values of a clean pass.
``EDGEGUARD_LINK_FUZZ_SETS`` selects sets by name (a shard of the nightly job). A kind the compiler takes needs its name
and its row there, its attributes and pulses here (``_inputs``, ``_new_attr``, ``_pulse``, ``_VALUES``) and its shard.

The round 4, 5 and 6 replays of the L3 fuzz on steps 2d, 9 and 9b are compile-level golden cases (GC-T6, GC-H1,
GC-I4, GC-EV6004, ``tests/test_link_kinds_neo4j.py`` and ``tests/test_link_kind_k6_neo4j.py``): their final worlds
are compiled and compared, not replayed as event histories through the settle.

The self-check of the slice goal (``test_the_slice_goal_on_a_graph_the_sync_the_settle_and_the_build_wrote``): on a
graph the sync, the settle and the build wrote from synthetic MISP records (all three kinds, amber and white, partner
links, an alias merge), check 18e reports 0 defects for K5-K7 (the gate's G3a) and a second build writes 0 links of
them (G3b).

The deterministic tests at the end run the same writers (2026-12-19, S2c review): the report phase notes the refs it
relinked or deleted, and the settle visits a link through them alone; S2-T8 end to end per kind (an amber link and an
open sibling with a restricted entry; 17z1, 17z2, 18a, 18e and 18f pass); check 13b follows a several-actor mark a
later record withdraws, as the compiler does; the settle reaches the link of a pair-carrying indicator whose pair is
dropped, and closes the lookups' superset when K5's per-run read or its lookup fails; K5's settle visits the whole
kind when the run touched an OTX input (2026-12-19, owner decision), so a pair dropped from a pulse its malware does
not cite and a pulse leaving the several-actor set both give the fresh value at that settle (B4, B5), and an OTX ref
without a report node makes every run settle the whole kind; a ``source:`` tag edit that empties and deletes an
indicator's or an actor's OTX edge, and a withdrawn curated claim that deletes its claim edge, are settled through the
deletion's stamp on the node (``sourced_removed_at``); a tag fact citing a pulse that names several actors gives no
attribution; a corrupt entry reads its refs red, and one on the malware's or the actor's own OTX record reads a pair
without a pulse id red (it never opens); a corrupt entry on an indicator's OTX edge keeps red the family without a
pulse ref and the pair without a pulse id its edge's other records state (2026-12-20, owner decision), a white one
still opening them, and a pair of a pulse the MISP writer cut from the record's ids; a tag names its malware or its
actor in any case (2026-12-21); a record whose own entry is not of the entry form at its write keeps its
refs, event and zones on its edge, and its refs read red; an entry the sync writes long (thousands of pulse families)
is of the entry form and reads at its record's level.

Same guards as ``tests/test_actor_alias_merge_neo4j.py``: every node written gets the test label.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import logging
import os
import random
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Collection, Dict, List, Optional, Set, Tuple

import pytest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
for _p in (ROOT / "src", TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import link_compiler_history as hist  # noqa: E402
from fake_misp import FakeMisp  # noqa: E402
from test_actor_alias_merge_neo4j import LABEL, URI, open_test_database  # noqa: E402  (same guards)

import link_compiler as lc  # noqa: E402
import link_tlp  # noqa: E402
import neo4j_client  # noqa: E402
import report_nodes as rn  # noqa: E402
import report_records as rr  # noqa: E402
import run_misp_to_neo4j as rm  # noqa: E402
from canonical_threat_actors import load_canonical_reference  # noqa: E402
from collectors.misp_writer import MISPWriter  # noqa: E402
from node_identity import compute_node_uuid  # noqa: E402
from report_records import ReportRow  # noqa: E402

pytestmark = pytest.mark.skipif(not URI, reason="EDGEGUARD_IT_NEO4J_URI is not set (no throwaway Neo4j)")

SEED = 20261219
SCENARIOS = hist.scenarios("EDGEGUARD_LINK_FUZZ_SCENARIOS", 20)
G1_SCENARIOS, G1_PER_CLASS = 200, 20  # the gate's G1: 200 scenarios per kind, each failure class in 20 of them
G1_MIXED_SCENARIOS = 40  # the nightly job's mixed scenarios: each failure class fires in at least one
# The scenarios each failure class occurred in (a fault that fired: its pass failed), per kind (the gate's G1 count),
# and those each GAP-13 input class was drawn in; written as JSON to EDGEGUARD_LINK_FUZZ_REPORT when set (the nightly
# job keeps it).
OCCURRED: Dict[str, Dict[str, Set[int]]] = {}
GAP13: Dict[str, Dict[str, Set[int]]] = {}
# Per scenario of K7 and of K12 (2026-12-22), the changes that took an indicator off a pulse its record cites, and the
# levels its links to that pulse's CVEs or techniques read at (``cited_report``).
LET_GO: Dict[str, Dict[int, List[str]]] = {}
LET_GO_LEVELS: Dict[str, Dict[int, Set[str]]] = {}
# The scenarios in which a finding came, or named another CVE, between the settle and the build (``FINDING_KINDS``;
# 2026-12-23), per scenario set.
FOUND: Dict[str, Set[int]] = {}
EDITED = "attribute value edited"
GAP13_CLASSES = ("attribute deleted", "event tag edited", EDITED)
WITHDRAWN = "node list claim withdrawn"  # the third class: the kinds that read a node list (``hist.NODE_LIST_KINDS``)
KINDS = hist.named("K5", "K6", "K7")  # the kinds of the tests with a world of their own (below the scenarios)
K5, K6, K7 = KINDS
K1, K2, K16 = hist.named("K1", "K2", "K16")  # stated by ATT&CK's own records alone
K13, K15 = TECHNIQUE_KINDS = hist.named("K13", "K15")  # by ATT&CK's list, the OTX reports and the node's facts
(K12,) = hist.named("K12")  # by the OTX reports alone, with ``cited_report`` as K7
K3, K4, K10, K11 = CLAIM_KINDS = hist.named("K3", "K4", "K10", "K11")  # by curated claims; K3, K4 by ATT&CK's lists too
K8, K9 = TAG_KINDS = hist.named("K8", "K9")  # by the CVE tags of an indicator's own attribute
# By the sectors of the feeds' records (K21: of the finding's CVE) and, but for K18 and K19, by the sector tags.
K17, K18, K19, K22, K21 = SECTOR_KINDS = hist.named("K17", "K18", "K19", "K22", "K21")
K23, K24 = PAIR_KINDS = hist.named("K23", "K24")  # a scanner's finding and its CVE, both ways
FINDING_KINDS = (K8, K21, K23, K24)  # the kinds that link a scanner's findings
ATTACK_KINDS = (K1, K2, K16, K13, K15, K3, K4)  # the kinds that read a record of ATT&CK
ATTACK_ONLY_KINDS = (K1, K2, K16)  # those whose world holds ATT&CK's objects and no other attribute
PULSE_KINDS = (K5, K6, K7, K13, K15, K12, K17, K18, K19)  # the kinds whose world holds OTX reports
CITING_KINDS = (K7, K12)  # the kinds that link an indicator a report let go of (``cited_report``)
# The mixed scenarios (2026-12-22): the inputs of every kind in one graph, every kind built, settled as the sync calls
# the settle and judged. ``EDGEGUARD_LINK_FUZZ_SETS`` selects scenario sets by name (a shard of the nightly job): the
# kinds of ``hist.NAMES`` and ``mixed``; all of them by default.
MIXED = "mixed"
# Per PR one scenario aims at each failure class and two at a refusal (``_scenario``).
MIXED_SCENARIOS = hist.scenarios("EDGEGUARD_LINK_MIXED_SCENARIOS", len(hist.FAULTS) + 1)
SETS = hist.selected("EDGEGUARD_LINK_FUZZ_SETS", (*hist.NAMES, MIXED))
FUZZED = tuple(name for name in SETS if name != MIXED)
# Per mixed scenario, the kinds it linked at any time.
MIXED_LINKED: Dict[int, Set[str]] = {}
SOURCES = ("alienvault_otx", "threatfox", "misp", "nvd", "cisa_ics", "mitre_attck", "coreideas")
PIDS = [f"{i:024x}" for i in range(0xF1, 0xF5)]
LEVELS = ["white", "white", "green", "amber", "amber+strict", "red"]
REPORT_LEVELS = ["white", "white", "green", "amber", "red"]
FAMILIES = ["fuzzfam-a", "fuzzfam-b", "fuzzfam-c"]
ACTORS = ["turla", "kimsuky", "fin7"]  # canonical names of the reference
DOMAINS = [f"d{i}.fuzz.example" for i in range(4)]
CVES = ["CVE-2026-7001", "CVE-2026-7002"]
SECTORS = ["energy", "finance", "healthcare"]
INDUSTRIES = ["Energy", "insurance", "Health", "Retail"]  # as a pulse names them; the last maps to no sector
ADVISORIES = ["ICSA-26-701-01", "ICSA-26-702-01", "ICSA-26-703-01"]  # the last is no node
# ATT&CK objects. T1086 is an id ATT&CK revoked in favour of T1059.001; T9999 is no node.
PHASED = ["T9001", "T9002", "T9003"]
TACTICS = ["TA9001", "TA9002", "TA9003"]
PHASES = ["fuzz-execution", "fuzz-impact", "fuzz-discovery"]
PARENTS = ["T9201", "T9202"]
SUBS = ["T9201.001", "T9201.002", "T9202.001"]
TOOLS = ["S9001", "S9002", "S9003"]
IMPLEMENTED = ["T9301", "T9302", "T1059.001"]
CITED = [*IMPLEMENTED, "T1086", "T9999"]


def _tag(source_id: str) -> str:
    return next(f"source:{k}" for k, v in rm.MISPToNeo4jSync.SOURCE_MAPPING.items() if v == source_id)


# --------------------------------------------------------------------------- #
# The MISP inputs
# --------------------------------------------------------------------------- #


@dataclass
class Attr:
    """One MISP attribute: *kind* is ``otx_ind``, ``tf_ind``, ``misp_ind``, ``otx_mal``, ``misp_mal``, ``otx_act``,
    ``otx_cve``, ``ics_cve`` (a CISA ICS record), or an ATT&CK object, ``mit_tec`` (a technique), ``mit_tac`` (a tactic), ``mit_too`` (a tool),
    ``mit_act`` (an actor) or ``mit_mal`` (a malware); ``mis_tec`` and so on are the same objects with ATT&CK's source
    tag taken off. ``cur_act`` and ``cur_mal`` are attributes of a curated package: the claims it makes of the node
    (``c`` of *meta*)."""

    uuid: str
    kind: str
    value: str
    event: str
    level: Optional[str]
    meta: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    event_tags: List[str] = field(default_factory=list)  # the event's own tags (an edited event tlp tag, GAP-13)

    @property
    def of_attack(self) -> bool:
        return self.kind[:4] in ("mit_", "mis_")

    def misp(self) -> Dict[str, Any]:
        sources = {"otx": "alienvault_otx", "tf_": "threatfox", "mis": None, "mit": "mitre_attck", "cur": "coreideas"}
        source = {**sources, "ics": "cisa_ics"}[self.kind[:3]]
        own_level = [f"tlp:{self.level}"] if self.level else []
        tags = ([_tag(source)] if source else []) + own_level + list(self.tags)
        types = {"ind": "domain", "mal": "malware-type", "act": "threat-actor", "cve": "vulnerability"}
        mtype = types.get(self.kind[-3:], "text")
        comment = ""
        if self.kind in ("otx_ind", "otx_cve"):
            comment = "OTX_META:" + json.dumps(self.meta, sort_keys=True)
        elif self.kind == "ics_cve":
            comment = "NVD_META:" + json.dumps(self.meta, sort_keys=True)
        elif self.kind == "tf_ind":
            comment = "TF_META:" + json.dumps(self.meta, sort_keys=True)
        elif self.kind in ("otx_mal", "otx_act"):
            comment = "MITRE_USES_TECHNIQUES:" + json.dumps({"t": [], **self.meta}, sort_keys=True)
        elif self.kind.startswith("cur_"):
            comment = rm.CURATED_CLAIMS_PREFIX + json.dumps({"c": [], **self.meta}, sort_keys=True)
        elif self.of_attack and self.kind[-3:] in ("too", "act", "mal"):
            comment = "MITRE_USES_TECHNIQUES:" + json.dumps(self.meta, sort_keys=True)
        elif self.kind.endswith("_tec"):
            comment = "MITRE_TACTIC_PHASES:" + json.dumps(self.meta, sort_keys=True)
        return {
            "type": mtype,
            "value": f"{self.value} - Fuzz {self.value}" if mtype == "text" else self.value,
            "uuid": self.uuid,
            "id": str(int(self.uuid[-6:], 16)),
            "category": "Network activity" if mtype == "domain" else "Other",
            "comment": comment,
            "Tag": [{"name": t} for t in tags],
        }


@dataclass
class Pulse:
    pid: str
    tlp: str
    indicators: List[str] = field(default_factory=list)
    cves: List[str] = field(default_factory=list)
    malware: List[str] = field(default_factory=list)
    adversary: str = ""
    techniques: List[str] = field(default_factory=list)

    @property
    def ref(self) -> str:
        return f"alienvault_otx:{self.pid}"

    def record(self) -> Dict[str, Any]:
        given = {
            "record_id": self.pid,
            "title": "Fuzz report",
            "description": "A generated report.",
            "published": "2026-12-01T10:00:00+00:00",
            "last_modified": "2026-12-01T10:00:00+00:00",
            "revision": 1,
            "tlp": self.tlp,
            "author": "fuzz",
            "industries": [],
            "targeted_countries": [],
            "tags": [],
            "references": [],
            "adversary": self.adversary,
            "malware_families": list(self.malware),
            "attack_ids": list(self.techniques),
            "cve_ids": list(self.cves),
            "indicators": [["domain", v] for v in self.indicators],
            "indicator_count": len(self.indicators),
        }
        return rr.build_record(rr.SOURCE_OTX, given, max_indicators=rr.INDICATORS_HARD_MAX)


@dataclass
class Inputs:
    attrs: Dict[str, Attr] = field(default_factory=dict)
    pulses: Dict[str, Pulse] = field(default_factory=dict)
    partners: List[Tuple[link_tlp.Kind, str, str]] = field(default_factory=list)
    findings: List[Tuple[str, str]] = field(default_factory=list)  # a scanner's findings, (uuid, CVE id)
    advisories: Dict[str, str] = field(default_factory=dict)  # K22, K21: the CISA ICS advisory nodes, id -> level
    serial: int = 0

    def uuid(self) -> str:
        self.serial += 1
        return f"77777777-7777-4777-8777-{self.serial:012x}"


def _event(attr: Attr) -> Dict[str, Any]:
    return {"id": attr.event, "info": f"EdgeGuard-fuzz-{attr.event}", "Tag": [{"name": t} for t in attr.event_tags]}


def _otx_ind_meta(rng: random.Random, kinds: hist.Kinds) -> Dict[str, Any]:
    pid = rng.choice(PIDS)
    meta: Dict[str, Any] = {"pulse_id": pid}
    if rng.random() < 0.3:
        meta["report_ids"] = sorted({pid, rng.choice(PIDS)})
    if K6 in kinds and rng.random() < 0.6:
        meta["mf"] = rng.sample(FAMILIES, rng.randint(1, 2))
    if K5 in kinds:
        pairs = []
        for _ in range(rng.randint(0, 2)):
            tail = f"::{rng.choice(PIDS)}" if rng.random() < 0.6 else ""
            pairs.append(f"{rng.choice(FAMILIES)}::{rng.choice(ACTORS)}{tail}")
        if pairs:
            meta["pa"] = pairs
        if rng.random() < 0.15:
            meta["sap"] = [rng.choice(PIDS)]
    if K12 in kinds:
        meta["attack_ids"] = _named_techniques(rng, 0)  # the node's list, which states nothing
    if K17 in kinds:
        meta.update(_stated_sectors(rng, "otx_industries", "report_stated_zones", meta.get("report_ids") or []))
    return meta


def _node_meta(rng: random.Random) -> Dict[str, Any]:
    pid = rng.choice(PIDS)
    return {"pid": pid, "rids": sorted({pid, rng.choice(PIDS)})} if rng.random() < 0.3 else {"pid": pid}


def _named_techniques(rng: random.Random, at_least: int = 1) -> List[str]:
    """Technique ids a list, a report or a claim names: one that is no node, and one ATT&CK revoked, among them."""
    return rng.sample(CITED, rng.randint(at_least, 3))


def _technique_tags(rng: random.Random) -> List[str]:
    named = _named_techniques(rng) if rng.random() < 0.6 else []
    return [f'misp-galaxy:mitre-attack-pattern="Fuzz {t} - {t}"' for t in named]


def _cve_tags(rng: random.Random, kinds: hist.Kinds) -> List[str]:
    """K8 and K9: the CVE tags of an indicator's attribute, in the spellings the sync reads; one CVE is no node."""
    if not set(kinds) & set(TAG_KINDS):
        return []
    named = rng.sample([*CVES, "CVE-2026-7999"], rng.randint(0, 2))
    return [rng.choice(("exploits:{}", "exploits:{}", "cve:{}")).format(c) for c in named]


def _stated_sectors(rng: random.Random, own: str, folded: str, reports: List[str]) -> Dict[str, Any]:
    """K17, K18, K19: the industries of an OTX record's pulse (key *own*) and the sectors the pulses folded into the
    record stated (key *folded*, ``"<sector>|<pulse>"``)."""
    out: Dict[str, Any] = {}
    if rng.random() < 0.6:
        out[own] = rng.sample(INDUSTRIES, rng.randint(1, 2))
    if reports and rng.random() < 0.6:
        out[folded] = sorted({f"{rng.choice(SECTORS)}|{rng.choice(reports)}" for _ in range(2)})
    return out


def _sector_tags(rng: random.Random, kinds: hist.Kinds, what: str) -> List[str]:
    """The sector kinds: the sectors a collector gave an attribute, and now and then a sector tag of another tool (a
    sector EdgeGuard does not track among them) on an attribute of no feed."""
    of = {"ind": (K17,), "act": (K18,), "mal": (K19,), "cve": (K22, K21)}[what[-3:]]
    if not set(kinds) & set(of):
        return []
    tags = [f"zone:{z}" for z in rng.sample(SECTORS, rng.randint(0, 2))]
    if what in ("misp_ind", "misp_cve") and rng.random() < 0.4:
        tags.append(rng.choice(("sector:", "target-sector:")) + rng.choice([*SECTORS, "water"]))
    return tags


def _advisory_attr(rng: random.Random, inputs: Inputs, kinds: hist.Kinds, value: str, event: str, level: str) -> Attr:
    """K22, K21: a CISA ICS record, whose advisories state every sector it gives."""
    named = {a: sorted(rng.sample(SECTORS, rng.randint(0, 2))) for a in rng.sample(ADVISORIES, rng.randint(1, 2))}
    tags = [f"zone:{z}" for z in sorted({z for zones in named.values() for z in zones})]
    meta = {"advisory_ids": sorted(named), "advisory_zones": named}
    return Attr(inputs.uuid(), "ics_cve", value, event, level, meta, tags)


def _attack_attr(rng: random.Random, inputs: Inputs, kinds: hist.Kinds, what: str, value: str) -> Attr:
    """An ATT&CK object: one attribute per object, as the collector writes it; a few are of the ICS domain."""
    meta: Dict[str, Any] = {}
    tags = [f"attack-domain:{'ics' if rng.random() < 0.15 else 'enterprise'}"]
    if what[-3:] in ("act", "mal"):
        # The software lists of a ThreatActor (2026-12-23): one name in another case, one that is no node.
        if K13 in kinds and what.endswith("_act") or K15 in kinds and what.endswith("_mal"):
            meta["t"] = _named_techniques(rng)
        if K3 in kinds and what.endswith("_act"):
            named = rng.sample([*FAMILIES, "fuzzfam-none"], rng.randint(1, 3))
            meta["m"] = [x.title() if rng.random() < 0.3 else x for x in named]
        if K4 in kinds and what.endswith("_act"):
            meta["s"] = rng.sample([*TOOLS, "S9999"], rng.randint(1, 3))
    elif what.endswith("_tac"):
        tags.append(f"mitre-tactic:{PHASES[TACTICS.index(value)] if rng.random() < 0.8 else rng.choice(PHASES)}")
    elif what.endswith("_too"):
        named = [*CITED, *(PHASED if K1 in kinds else []), *(SUBS if K2 in kinds else [])]
        meta = {"t": rng.sample(named, rng.randint(1, 3))}
    elif value in PHASED or K1 in kinds:
        meta = {"p": [p.title() if rng.random() < 0.2 else p for p in rng.sample(PHASES, rng.randint(1, 2))]}
    return Attr(inputs.uuid(), what, value, str(300 + inputs.serial + 1), rng.choice(LEVELS), meta, tags)


# The curated claims of the kinds no other input names (2026-12-23): the predicate, the ends, one that is no node.
_CLAIMED = {
    "cur_act": (
        (K3, "uses_malware", [*FAMILIES, "fuzzfam-none"]),
        (K4, "uses_tool", [*TOOLS, "S9999"]),
        (K10, "exploits", [*CVES, "CVE-2026-7999"]),
    ),
    "cur_mal": ((K11, "exploits", [*CVES, "CVE-2026-7999"]),),
}


def _new_attr(rng: random.Random, inputs: Inputs, kinds: hist.Kinds, what: str, value: str) -> Attr:
    if what[:4] in ("mit_", "mis_"):
        return _attack_attr(rng, inputs, kinds, what, value)
    level = rng.choice(LEVELS)
    # One event per attribute: the sync dedupes the items of one event by node key, and a history that rewrites one
    # attribute of an event (where the real sync rewrites the whole event) would then differ from a fresh write.
    event = str(300 + inputs.serial + 1)
    if what == "otx_ind":
        return Attr(inputs.uuid(), what, value, event, level, _otx_ind_meta(rng, kinds), _sector_tags(rng, kinds, what))
    if what == "tf_ind":
        return Attr(inputs.uuid(), what, value, event, level, {"malware_family": rng.choice(FAMILIES).upper()})
    if what == "misp_ind":
        named = [f'misp-galaxy:malware="{rng.choice(FAMILIES)}"'] if K6 in kinds else []
        named += _cve_tags(rng, kinds) + _sector_tags(rng, kinds, what)
        return Attr(inputs.uuid(), what, value, event, level, tags=named)
    if what == "ics_cve":
        return _advisory_attr(rng, inputs, kinds, value, event, level)
    if what == "otx_cve":
        cited = {"pulse_id": rng.choice(PIDS)}
        return Attr(inputs.uuid(), what, value, event, level, cited, _sector_tags(rng, kinds, what))
    if what.startswith("cur_"):
        claims = []
        if (K13 if what == "cur_act" else K15) in kinds:
            verb = {"cur_act": "uses_technique", "cur_mal": "implements_technique"}[what]
            claims = [{"p": verb, "o": t, "id": f"c{rng.randint(1, 3)}"} for t in _named_techniques(rng, 0)]
        for kind, verb, ends in _CLAIMED[what]:
            if kind in kinds:
                named = rng.sample(ends, rng.randint(0, min(3, len(ends))))
                claims += [{"p": verb, "o": x, "id": f"c{rng.randint(4, 6)}"} for x in named]
        return Attr(inputs.uuid(), what, value, event, level, {"c": claims} if claims else {})
    tags = [f"threat-actor:{rng.choice(ACTORS)}"] if what.endswith("_mal") and rng.random() < 0.5 else []
    meta = _node_meta(rng) if what.startswith("otx") else {}
    if K13 in kinds and what.endswith("_act"):
        tags += _technique_tags(rng)
    if (K18 in kinds and what == "otx_act") or (K19 in kinds and what == "otx_mal"):
        meta.update(_stated_sectors(rng, "ind", "rsz", meta.get("rids") or []))
    tags += _sector_tags(rng, kinds, what)
    if set(kinds) & set(TECHNIQUE_KINDS) and what.startswith("otx"):
        meta["rt"] = _named_techniques(rng, 0)
        if rng.random() < 0.3:
            meta["t"] = _named_techniques(rng)
    return Attr(inputs.uuid(), what, value, event, level, meta, tags)


def _inputs(rng: random.Random, kinds: hist.Kinds, inputs: Optional[Inputs] = None) -> Inputs:
    """The MISP inputs of *kinds*: the attributes each of them reads, and pulses that name the ends of all of them."""
    inputs = inputs if inputs is not None else Inputs()
    assert kinds and set(kinds) <= {
        *PULSE_KINDS,
        *ATTACK_KINDS,
        *CLAIM_KINDS,
        *TAG_KINDS,
        *SECTOR_KINDS,
        *PAIR_KINDS,
    }, "a kind without inputs of its own has no scenario"

    def add(what: str, value: str) -> None:
        attr = _new_attr(rng, inputs, kinds, what, value)
        inputs.attrs[attr.uuid] = attr

    if K7 in kinds:
        for v in DOMAINS:
            add("otx_ind", v)
        for c in CVES:
            add("otx_cve", c)
    if K12 in kinds and K7 not in kinds:
        for v in DOMAINS:
            add("otx_ind", v)
    if K6 in kinds:
        for v in DOMAINS:
            for what in ("otx_ind", "tf_ind", "misp_ind"):
                if rng.random() < 0.6:
                    add(what, v)
        for name in FAMILIES:
            add("otx_mal", name)
    if K5 in kinds:
        for name in FAMILIES:
            add("otx_mal", name)
            if rng.random() < 0.4:
                add("misp_mal", name)
        for name in ACTORS:
            add("otx_act", name)
        for v in DOMAINS:
            add("otx_ind", v)
    if K1 in kinds:
        for v in PHASED:
            add("mit_tec", v)
        for v in TACTICS:
            add("mit_tac", v)
    if K2 in kinds:
        for i, v in enumerate([*SUBS, *PARENTS]):
            if i == 0 or v == PARENTS[0] or rng.random() < 0.8:
                add("mit_tec", v)
    if {K16, K12, *TECHNIQUE_KINDS} & set(kinds):
        for v in IMPLEMENTED:
            add("mit_tec", v)
    if K16 in kinds:
        for v in TOOLS:
            add("mit_too", v)
    for kind, what, values in ((K13, "act", ACTORS), (K15, "mal", FAMILIES)):
        for v in values if kind in kinds else ():
            add(f"otx_{what}", v)
            for other in (f"mit_{what}", f"misp_{what}", f"cur_{what}"):
                if rng.random() < 0.6:
                    add(other, v)
    _claim_inputs(rng, kinds, inputs, add)
    _tag_inputs(kinds, inputs, add)
    _sector_inputs(rng, kinds, inputs, add)
    if set(kinds) & set(PULSE_KINDS):
        for pid in PIDS[:3]:
            inputs.pulses[pid] = _pulse(rng, kinds, pid)
    return inputs


def _claim_inputs(rng: random.Random, kinds: hist.Kinds, inputs: Inputs, add: Callable[[str, str], None]) -> None:
    """The attributes of K3, K4, K10 and K11 (2026-12-23): the start nodes with their claims and, for K3 and K4,
    ATT&CK's list, and the end nodes. No OTX attribute: a graph without an OTX report would refuse its settle (0.6).
    An attribute the world holds already (a mixed scenario's) is not drawn twice."""
    held = {(a.kind, a.value) for a in inputs.attrs.values()}

    def once(what: str, value: str) -> None:
        if (what, value) not in held:
            add(what, value)

    if {K3, K4, K10} & set(kinds):
        for v in ACTORS:
            once("misp_act", v)
            if {K3, K4} & set(kinds) and rng.random() < 0.8:
                once("mit_act", v)
            if rng.random() < 0.8:
                once("cur_act", v)
    if K3 in kinds:
        for v in FAMILIES:
            once("mit_mal", v)
    if K4 in kinds:
        for v in TOOLS:
            once("mit_too", v)
    if K11 in kinds:
        for v in FAMILIES:
            once("misp_mal", v)
            once("cur_mal", v)
    if {K10, K11} & set(kinds):
        for v in CVES:
            once("misp_cve", v)


def _tag_inputs(kinds: hist.Kinds, inputs: Inputs, add: Callable[[str, str], None]) -> None:
    """The inputs of K8 and K9 (2026-12-23): indicators whose attribute may name a CVE in a tag, the CVEs, and the
    findings, which no MISP attribute writes. An attribute the world holds already is not drawn twice."""
    held = {(a.kind, a.value) for a in inputs.attrs.values()}
    wanted = [("misp_ind", v) for v in DOMAINS if set(kinds) & set(TAG_KINDS)]
    wanted += [("misp_cve", v) for v in CVES if {K9, *PAIR_KINDS} & set(kinds)]
    for what, value in wanted:
        if (what, value) not in held:
            add(what, value)
    if set(FINDING_KINDS) & set(kinds) and not inputs.findings:
        for cve in (*CVES, CVES[0]):
            inputs.findings.append((inputs.uuid(), cve))


def _sector_inputs(rng: random.Random, kinds: hist.Kinds, inputs: Inputs, add: Callable[[str, str], None]) -> None:
    """The inputs of the sector kinds (2026-12-23): per node an attribute of the feed that states sectors and one of no
    feed, whose sectors are guessed. An attribute the world holds already is not drawn twice."""
    held = {(a.kind, a.value) for a in inputs.attrs.values()}
    wanted: List[Tuple[str, str]] = []
    for kind, what, values in ((K17, "ind", DOMAINS), (K18, "act", ACTORS), (K19, "mal", FAMILIES)):
        if kind in kinds:
            wanted += [(f"{feed}_{what}", v) for v in values for feed in ("otx", "misp")]
    if {K22, K21} & set(kinds):
        wanted += [(f"{feed}_cve", v) for v in CVES for feed in ("ics", "misp")]
        inputs.advisories = {a: rng.choice(REPORT_LEVELS) for a in ADVISORIES[:2]}
    for what, value in wanted:
        if (what, value) not in held:
            add(what, value)


def _pulse(rng: random.Random, kinds: hist.Kinds, pid: str) -> Pulse:
    pulse = Pulse(pid, rng.choice(REPORT_LEVELS))
    if {K6, K7, K12} & set(kinds):
        pulse.indicators = rng.sample(DOMAINS, rng.randint(1, 3))
    if K7 in kinds:
        pulse.cves = rng.sample(CVES, rng.randint(1, 2))
    if {K5, K6, K15} & set(kinds):
        pulse.malware = rng.sample(FAMILIES, rng.randint(1, 2))
    if {K5, K13} & set(kinds):
        pulse.adversary = rng.choice(ACTORS)
    if {K12, *TECHNIQUE_KINDS} & set(kinds):
        pulse.techniques = _named_techniques(rng)
    return pulse


@dataclass
class Change:
    attrs: Set[str] = field(default_factory=set)
    pulses: Set[str] = field(default_factory=set)
    deleted: Set[str] = field(default_factory=set)
    gap13: Set[str] = field(default_factory=set)  # the GAP-13 input classes of this change
    placed: Set[str] = field(default_factory=set)  # ATT&CK attributes with new tags (domain, short name)
    events: Set[str] = field(default_factory=set)  # the events of attributes deleted in MISP: the sync reads them
    let_go: List[str] = field(default_factory=list)  # K7, K12: the pulses that dropped an indicator citing them


def _lose(rng: random.Random, inputs: Inputs, change: Change) -> None:
    """A change that takes inputs away (so that a pass has lost links for the share guard to judge): a pulse's
    members emptied, or an attribute's link inputs (pairs, families, tags, claims) dropped, its pulse kept; an ATT&CK
    object loses ATT&CK's source tag (its list would stay on the node)."""
    if rng.random() < 0.5 and inputs.pulses:
        pid = rng.choice(sorted(inputs.pulses))
        pulse = inputs.pulses[pid]
        pulse.indicators, pulse.cves, pulse.malware, pulse.adversary, pulse.techniques = [], [], [], "", []
        change.pulses.add(pid)
        return
    # Not one with new tags in this change: the node would keep what ATT&CK gave it (as in ``_mutate``, op "source").
    attr = inputs.attrs[rng.choice(sorted(set(inputs.attrs) - change.placed) or sorted(inputs.attrs))]
    change.attrs.add(attr.uuid)
    if attr.of_attack:
        attr.kind = "mis" + attr.kind[3:]
        return
    attr.meta = {k: v for k, v in attr.meta.items() if k in ("pulse_id", "pid")}
    attr.tags = []


def _pids_of(attr: Attr) -> Set[str]:
    """The pulses an attribute's OTX record cites (``pulse_id``/``report_ids`` or ``pid``/``rids``)."""
    meta = attr.meta
    return {str(x) for x in [meta.get("pulse_id"), meta.get("pid")] + list(meta.get("report_ids") or []) if x} | {
        str(x) for x in meta.get("rids") or []
    }


def _drop_pairs(rng: random.Random, inputs: Inputs, change: Change) -> bool:
    """K5 (2026-12-19, S2c): an indicator's OTX record drops the pairs whose pulse (the pair's own, else the
    indicator's) its malware's OTX records do not cite: no pair-table row names the indicator then, and no path from
    the touched indicator reaches the malware (B4). False when no indicator carries such a pair."""
    cited: Dict[str, Set[str]] = {}
    for attr in inputs.attrs.values():
        if attr.kind == "otx_mal":
            cited.setdefault(attr.value, set()).update(_pids_of(attr))
    carriers = []
    for attr in inputs.attrs.values():
        if attr.kind != "otx_ind" or not attr.meta.get("pa"):
            continue
        own = str(attr.meta.get("pulse_id") or "")
        keep = [p for p in attr.meta["pa"] if (p.split("::")[2:] or [own])[0] in cited.get(p.split("::")[0], set())]
        if keep != list(attr.meta["pa"]):
            carriers.append((attr, keep))
    if not carriers:
        return False
    attr, keep = carriers[rng.randrange(len(carriers))]
    attr.meta = {k: v for k, v in attr.meta.items() if k != "pa"}
    if keep:
        attr.meta["pa"] = keep
    change.attrs.add(attr.uuid)
    return True


def _move_actor(rng: random.Random, inputs: Inputs, change: Change) -> bool:
    """K5 (2026-12-19, S2c): an actor's OTX record moves off a pulse that two or more actors cite (the pulse may
    leave the several-actor set: a link elsewhere that cites it may open, B5). False when no pulse is cited by two
    actors."""
    by_pulse: Dict[str, List[Attr]] = {}
    for attr in inputs.attrs.values():
        if attr.kind == "otx_act":
            for pid in _pids_of(attr):
                by_pulse.setdefault(pid, []).append(attr)
    shared = sorted(pid for pid, attrs in by_pulse.items() if len({a.value for a in attrs}) >= 2)
    if not shared:
        return False
    pid = rng.choice(shared)
    attr = rng.choice(sorted(by_pulse[pid], key=lambda a: a.uuid))
    attr.meta = {"pid": rng.choice([p for p in PIDS if p != pid])}
    change.attrs.add(attr.uuid)
    return True


def _let_go(rng: random.Random, inputs: Inputs, change: Change) -> bool:
    """K7 and K12 (2026-12-22): a pulse that names a CVE or a technique drops from its list an indicator whose own OTX
    record cites it. False when no pulse lists such an indicator."""
    held = [
        (pid, attr.value)
        for pid, pulse in sorted(inputs.pulses.items())
        for attr in inputs.attrs.values()
        if attr.kind == "otx_ind"
        and (pulse.cves or pulse.techniques)
        and attr.value in pulse.indicators
        and pid in _pids_of(attr)
    ]
    if not held:
        return False
    pid, value = rng.choice(held)
    inputs.pulses[pid].indicators.remove(value)
    change.pulses.add(pid)
    change.let_go.append(f"{pid} {value}")
    return True


def _edit_value(rng: random.Random, inputs: Inputs, change: Change) -> bool:
    """2026-12-24 (S4): an attribute's value edited in MISP to that of another attribute of its kind. It writes the other
    node from then on, and its record leaves the node it wrote before. False when no other value of the kind exists."""
    values: Dict[str, Set[str]] = {}
    for attr in inputs.attrs.values():
        if not attr.of_attack:
            values.setdefault(attr.kind, set()).add(attr.value)
    movable = [a for _, a in sorted(inputs.attrs.items()) if len(values.get(a.kind, ())) > 1]
    if not movable:
        return False
    attr = rng.choice(movable)
    attr.value = rng.choice(sorted(values[attr.kind] - {attr.value}))
    change.attrs.add(attr.uuid)
    change.gap13.add(EDITED)
    return True


def _mutate(rng: random.Random, inputs: Inputs, kinds: hist.Kinds, change: Change) -> None:
    if rng.random() < 0.08 and len(inputs.attrs) > 1:
        # GAP-13: an attribute deleted in MISP. The sync reads its event, which no longer lists it, and takes its record
        # off the graph (2026-12-24, S4).
        uuid = rng.choice(sorted(inputs.attrs))
        change.events.add(inputs.attrs.pop(uuid).event)
        change.attrs.discard(uuid)
        change.gap13.add("attribute deleted")
        return
    if rng.random() < 0.06 and _edit_value(rng, inputs, change):
        return
    if rng.random() < 0.08:
        # GAP-13: the event's tlp tag edited by hand (the attribute's own tag dropped half the time); the sync reads
        # the event again.
        attr = inputs.attrs[rng.choice(sorted(inputs.attrs))]
        edited = [f"tlp:{rng.choice(LEVELS)}"]
        for other in inputs.attrs.values():
            if other.event == attr.event:  # 2026-12-26: the tags of an event are those of all its attributes
                other.event_tags = edited
                change.attrs.add(other.uuid)
        if rng.random() < 0.5:
            attr.level = None
        change.gap13.add("event tag edited")
        return
    if set(kinds) & set(ATTACK_KINDS) and rng.random() < 0.08:
        # GAP-13: a claim ATT&CK no longer makes. The sync only adds to the node's list, so the graph keeps it.
        listed = [a for _, a in sorted(inputs.attrs.items()) if a.of_attack and a.kind.startswith("mit") and a.meta]
        if listed:
            attr = rng.choice(listed)
            key = next(iter(attr.meta)) if len(attr.meta) == 1 else rng.choice(sorted(attr.meta))
            attr.meta = {k: v[1:] if k == key else v for k, v in attr.meta.items() if k != key or len(v) > 1}
            change.attrs.add(attr.uuid)
            change.gap13.add(WITHDRAWN)
            return
    ops = ["retag", "retag", "meta", "tags"]
    if set(kinds) & set(PULSE_KINDS):
        ops += ["pulse_level", "pulse_members", "pulse"]
    if set(kinds) & set(ATTACK_KINDS):
        ops += ["source"]
    if inputs.advisories:
        ops += ["advisory"]
    if K5 in kinds:
        ops += ["drop_pairs", "move_actor"]  # 2026-12-19 (S2c): the inputs of K5's whole-kind settle
    if set(CITING_KINDS) & set(kinds):
        ops += ["let_go", "let_go"]  # 2026-12-22: a report whose list drops an indicator that cites it
    op = rng.choice(ops)
    if op == "let_go" and _let_go(rng, inputs, change):
        return
    if op == "drop_pairs" and _drop_pairs(rng, inputs, change):
        return
    if op == "move_actor" and _move_actor(rng, inputs, change):
        return
    if op in ("drop_pairs", "move_actor", "let_go"):
        op = "retag"
    if op == "advisory":
        inputs.advisories[rng.choice(sorted(inputs.advisories))] = rng.choice(REPORT_LEVELS)
        return
    if op.startswith("pulse"):
        pid = rng.choice(PIDS)
        if op == "pulse":
            # The last OTX report is never deleted: a graph without one fails its input health (0.6, the settle
            # refuses by design), which is no failure class of the gate.
            if pid in inputs.pulses and len(inputs.pulses) > 1:
                del inputs.pulses[pid]
                change.deleted.add(pid)
                change.pulses.discard(pid)
            else:
                inputs.pulses[pid] = _pulse(rng, kinds, pid)
                change.pulses.add(pid)
                change.deleted.discard(pid)
        elif pid in inputs.pulses:
            fresh = _pulse(rng, kinds, pid)
            if op == "pulse_level":
                inputs.pulses[pid].tlp = fresh.tlp
            else:
                fresh.tlp = inputs.pulses[pid].tlp
                inputs.pulses[pid] = fresh
            change.pulses.add(pid)
        return
    attr = inputs.attrs[rng.choice(sorted(inputs.attrs))]
    change.attrs.add(attr.uuid)
    if op == "retag":
        attr.level = rng.choice(LEVELS)
        return
    if op == "source" and attr.uuid in change.placed:
        # New tags and a lost source tag in one sync: the node keeps what ATT&CK gave it, by design (see below).
        attr.level = rng.choice(LEVELS)
        return
    if op == "source" and attr.of_attack:
        attr.kind = ("mis" if attr.kind.startswith("mit") else "mit") + attr.kind[3:]
        return
    if op == "tags" and attr.of_attack and not attr.kind.startswith("mit"):
        # The node keeps the domain and the short name ATT&CK gave it (another source only fills them): a history that
        # edits the tags of an object without ATT&CK's source tag differs from a fresh write by design.
        attr.level = rng.choice(LEVELS)
        return
    fresh = _new_attr(rng, inputs, kinds, attr.kind, attr.value)
    if op in ("meta", "source") and attr.of_attack:
        # A list only grows (a claim taken back is GAP-13, above).
        attr.meta = {k: list(dict.fromkeys([*attr.meta.get(k, []), *v])) for k, v in fresh.meta.items()} or attr.meta
    elif op in ("meta", "source"):
        attr.meta = fresh.meta
    else:
        attr.tags = fresh.tags
        if attr.of_attack:
            change.placed.add(attr.uuid)


# --------------------------------------------------------------------------- #
# The writers
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def raw_driver():
    yield from open_test_database()


def _cypher(driver, statement: str, **params: Any) -> List[Dict[str, Any]]:
    with driver.session() as session:
        return [dict(r) for r in session.run(statement, **params)]


def _reset(driver) -> None:
    """An empty graph but for the sources and the sectors (which a compile or the campaign step creates once)."""
    _cypher(driver, f"MATCH (n:{LABEL}) DETACH DELETE n")
    for name in SECTORS:
        _cypher(driver, f"CREATE (:Sector:{LABEL} {{name: $n, uuid: $u}})", n=name, u=_sector_uuid(name))
    for source_id in SOURCES:
        _cypher(
            driver,
            f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
            s=source_id,
            u=compute_node_uuid("Source", {"source_id": source_id}),
        )


def _sector_uuid(name: str) -> str:
    return compute_node_uuid("Sector", {"name": name})


def _label_all(driver) -> None:
    _cypher(driver, f"MATCH (n) WHERE NOT n:{LABEL} SET n:{LABEL}")


@pytest.fixture
def client(raw_driver, monkeypatch):
    hist.default_settings(monkeypatch)
    monkeypatch.setattr(rm, "record_collection_success", lambda *a, **k: None)
    monkeypatch.setattr(rm, "record_collection_failure", lambda *a, **k: None)
    _reset(raw_driver)
    c = neo4j_client.Neo4jClient(
        URI, os.getenv("EDGEGUARD_IT_NEO4J_USER", "neo4j"), os.getenv("EDGEGUARD_IT_NEO4J_PASSWORD", "")
    )
    assert c.connect()
    yield c
    c.close()
    _label_all(raw_driver)
    _cypher(raw_driver, f"MATCH (n:{LABEL}) DETACH DELETE n")


def _sync(client) -> rm.MISPToNeo4jSync:
    """A sync of one run: its run start read first, as ``run()`` reads it. Its MISP is empty until ``_write`` or the test
    gives it one (``_misp``)."""
    sync = FakeMisp().attach(rm.MISPToNeo4jSync(neo4j_client=client))
    sync.neo4j = client
    sync.stats.update(rm._report_phase_stats())
    sync._run_start = sync._read_run_start()
    return sync


def _misp(inputs: Inputs) -> FakeMisp:
    """The MISP that holds *inputs* (2026-12-26): the settle reads the open records of a node again when another closed."""
    events: Dict[str, Tuple[Dict[str, Any], List[Dict[str, Any]]]] = {}
    for uuid in sorted(inputs.attrs):
        attr = inputs.attrs[uuid]
        event, attributes = events.setdefault(attr.event, (_event(attr), []))
        assert event == _event(attr), "an event has one set of tags"
        attributes.append(attr.misp())
    return FakeMisp(*events.values())


REPORT_EVENT = "290"  # the MISP event of every fuzz report


def _write(
    sync, driver, inputs: Inputs, attrs: List[str], pulses: List[str], deleted: List[str], events: Collection[str] = ()
) -> None:
    """The sync's writes: the attributes' items (one ``sync_to_neo4j``), the changed pulses' report nodes, the report
    phase's link pass over them (``_run_report_link_pass``) and its reconcile (``_reconcile_reports``: the event lists
    every pulse but the deleted ones), then the retraction (``_retract_records``) over the events of *attrs* and
    *events*. The phase notes the refs it relinked or deleted itself."""
    client = _misp(inputs).attach(sync).neo4j
    sync._record_writes = client.note_record_writes()
    _write_findings(driver, inputs)
    _write_advisories(driver, inputs)
    # A claim names a node and never creates it: the curated attributes come after the nodes' own.
    for uuid in sorted(attrs, key=lambda u: inputs.attrs[u].kind.startswith("cur_")):
        attr = inputs.attrs[uuid]
        item = sync.parse_attribute(attr.misp(), _event(attr))
        assert item is not None, attr.kind
        sync.sync_to_neo4j(rm._dedupe_parsed_items([item]))
    _label_all(driver)
    records = [inputs.pulses[pid].record() for pid in pulses if pid in inputs.pulses]
    if records:
        states = {s["record_ref"]: s for s in client.report_node_states() or []}
        rows = [
            rn.node_row(
                r,
                misp_event_id=REPORT_EVENT,
                misp_report_timestamp=1764288000,
                tlp=r["tlp"],
                report_tag_tlp=r["tlp"],
                description_edited=False,
            )
            for r in records
        ]
        assert client.merge_reports_batch(rn.THREAT_REPORT, rows, states=states).failed == {}
        _label_all(driver)
        accepted = [
            rm.AcceptedReport(
                record_ref=r["record_ref"],
                label=rn.THREAT_REPORT,
                record=r,
                node=row,
                event_id=REPORT_EVENT,
                state=states.get(r["record_ref"]),
                selected=True,
                written=True,
            )
            for r, row in zip(records, rows, strict=True)
        ]
        out = sync._run_report_link_pass(accepted, "full")
        assert out["errors"] == 0, out
        _label_all(driver)
    if deleted:
        _reconcile(sync, client, {f"alienvault_otx:{p}" for p in deleted})
    _retract(sync, inputs, attrs, {*events, *(inputs.attrs[uuid].event for uuid in attrs)})


def _retract(sync, inputs: Inputs, attrs: List[str], events: Set[str]) -> None:
    """The sync's retraction (2026-12-24, S4) after a complete read of *events*, each listing what *inputs* holds of it."""
    sync._event_reads = {}
    sync._event_index_rows = {}
    for event in sorted(events):
        listed = [inputs.attrs[uuid].misp() for uuid in sorted(inputs.attrs) if inputs.attrs[uuid].event == event]
        sync._event_index_rows[event] = {"id": event, "attribute_count": len(listed)}
        sync._note_event_read(event, {"id": event}, listed)
    for uuid in attrs:
        sync._note_parsed_attribute(inputs.attrs[uuid].event, inputs.attrs[uuid].misp(), {"parsed": True})
    sync._retract_records("incremental")
    assert not sync.stats.get("record_retraction_errors") and not sync.stats.get("records_moved_unconfirmed"), (
        sync.stats
    )


def _nodes(driver) -> Dict[str, bool]:
    """Per node uuid whether a record gives it (an entry on a ``SOURCED_FROM`` edge): a node left with a curated claim
    alone is not one a sync of the final MISP writes, as the claim needs a node of its own feed. A scanner's finding has
    none and counts as one that has."""
    rows = _cypher(
        driver,
        f"MATCH (n:{LABEL}) WHERE n.uuid IS NOT NULL AND NOT n:Source AND NOT n:Sector "
        "RETURN n.uuid AS u, n:Vulnerability OR EXISTS { MATCH (n)-[r:SOURCED_FROM]->(:Source) "
        "WHERE size(coalesce(r.record_tlps, [])) > 0 } AS sourced",
    )
    return {str(r["u"]): bool(r["sourced"]) for r in rows}


def _write_findings(driver, inputs: Inputs) -> None:
    """The scanner's findings (``FINDING_KINDS``), as another system writes them: no EdgeGuard property, no time stamp."""
    for uuid, cve in inputs.findings:
        _cypher(driver, f"MERGE (v:Vulnerability:{LABEL} {{uuid: $u}}) SET v.cve_id = $c", u=uuid, c=cve)


def _write_advisories(driver, inputs: Inputs) -> None:
    """The nodes of the CISA ICS advisories (K22, K21) at their current level."""
    for advisory, level in inputs.advisories.items():
        ref = f"cisa_ics:{advisory}"
        _cypher(
            driver,
            f"MERGE (a:VulnerabilityAdvisory:{LABEL} {{record_ref: $r}}) "
            "SET a.uuid = $u, a.tlp = $l, a.edgeguard_managed = true",
            r=ref,
            u=compute_node_uuid("VulnerabilityAdvisory", {"record_ref": ref}),
            l=level,
        )


def _reconcile(sync, client, gone: Set[str]) -> None:
    """The report phase's reconcile of the fuzz's event: its listing holds every report node but those of *gone*,
    which the reconcile deletes (``absent_in_event``)."""
    states = client.report_node_states() or []
    listed = tuple(
        ReportRow(
            uuid=str(s["uuid"]).lower(),
            id=None,
            event_id=REPORT_EVENT,
            timestamp=None,
            deleted=False,
            content=None,
            tags=None,
        )
        for s in states
        if s.get("record_ref") not in gone
    )
    inbox = {
        REPORT_EVENT: rm.EventReports(
            event_id=REPORT_EVENT,
            info=None,
            orgc=None,
            event_tags=None,
            path="view",
            tags_known=True,
            listing_complete=True,
            rows=listed,
            reads=(),
            skipped=0,
        )
    }
    errors = int(sync.stats.get("report_errors", 0) or 0)
    sync._reconcile_reports(inbox, states, "incremental")
    assert int(sync.stats.get("report_errors", 0) or 0) == errors, "the reconcile deleted the nodes"


def _node_uuid(driver, label: str, key: str, value: str) -> Optional[str]:
    rows = _cypher(driver, f"MATCH (n:{label} {{{key}: $v}}) RETURN n.uuid AS u ORDER BY u", v=value)
    return rows[0]["u"] if rows else None


_KEYS = {"Malware": "name", "ThreatActor": "name", "Indicator": "value", "CVE": "cve_id", "Vulnerability": "cve_id"}
_KEYS.update({**dict.fromkeys(("Technique", "Tactic", "Tool"), "mitre_id"), "Sector": "name"})
_VALUES = {
    K5: (FAMILIES, ACTORS),
    K6: (DOMAINS, FAMILIES),
    K7: (DOMAINS, CVES),
    K1: (PHASED, TACTICS),
    K2: (SUBS, PARENTS),
    K16: (TOOLS, IMPLEMENTED),
    K13: (ACTORS, IMPLEMENTED),
    K15: (FAMILIES, IMPLEMENTED),
    K12: (DOMAINS, IMPLEMENTED),
    K3: (ACTORS, FAMILIES),
    K4: (ACTORS, TOOLS),
    K10: (ACTORS, CVES),
    K11: (FAMILIES, CVES),
    K8: (DOMAINS, CVES),
    K9: (DOMAINS, CVES),
    K17: (DOMAINS, SECTORS),
    K18: (ACTORS, SECTORS),
    K19: (FAMILIES, SECTORS),
    K22: (CVES, SECTORS),
    K21: (CVES, SECTORS),
    K23: (CVES, CVES),
    K24: (CVES, CVES),
}


def _one_of(rng: random.Random, kinds: hist.Kinds) -> link_tlp.Kind:
    """One of *kinds*; a scenario of one kind draws nothing for it."""
    return kinds[0] if len(kinds) == 1 else rng.choice(kinds)


def _partner(rng: random.Random, driver, inputs: Inputs, kind: link_tlp.Kind) -> None:
    starts, ends = _VALUES[kind]
    s = _node_uuid(driver, kind[1], _KEYS[kind[1]], rng.choice(starts))
    e = _node_uuid(driver, kind[2], _KEYS[kind[2]], rng.choice(ends))
    if s and e and (kind, s, e) not in inputs.partners:
        inputs.partners.append((kind, s, e))
        _write_partner(driver, (kind, s, e))


def _write_partner(driver, pair: Tuple[link_tlp.Kind, str, str]) -> None:
    (rel, start, end), s, e = pair
    _cypher(
        driver,
        f'MATCH (s:{start} {{uuid: $s}}), (e:{end} {{uuid: $e}}) CREATE (s)-[:{rel} {{source: "partner"}}]->(e)',
        s=s,
        e=e,
    )


def _fault(
    rng: random.Random, names: Tuple[str, ...], kind: link_tlp.Kind, target: Optional[str] = None
) -> Optional[hist.Fault]:
    """A fault for a pass that may suffer *names*: the scenario's *target* class most of the time (each scenario
    aims at one class, so that every class fires in enough scenarios for G1), now and then another one."""
    names = hist.faults_for(kind, names)
    if target in names and rng.random() < 0.6:
        return hist.Fault(target, kind)
    if rng.random() >= 0.15 or not names:
        return None
    return hist.Fault(rng.choice(names), kind)


def _count(name: str, fault: Optional[hist.Fault], results: List[lc.CompileResult], ok: bool, n: int) -> None:
    """A fault that fired (its pass failed with its stage) counts for G1 in the scenario set *name*; it always fails the
    pass."""
    if fault is None or not hist.fired(fault, results):
        return
    assert not ok, ("a fault that fired fails its pass", fault)
    OCCURRED.setdefault(name, {}).setdefault(fault.name, set()).add(n)


def _settle(
    sync, client, monkeypatch, fault: Optional[hist.Fault], kinds: Optional[hist.Kinds]
) -> Tuple[bool, List[lc.CompileResult]]:
    """The sync's settle of *kinds* (None: as the sync calls it, every registered kind), a fault injected: whether it
    succeeded (no ``link_tlp_errors``) and the kinds' results. The sync names no kinds, so they are given here."""
    captured: List[lc.SettleResult] = []
    real = lc.settle_kinds

    def settle_kinds(c, levels, **kw):
        if fault is not None and fault.name == "settle":
            levels = None  # the settle's compile reads no levels map: every kind closes its visit set (0.8)
        assert "kinds" not in kw, "the sync settles every registered kind"
        result = real(c, levels, **(kw if kinds is None else {**kw, "kinds": list(kinds)}))
        captured.append(result)
        return result

    with monkeypatch.context() as m:
        m.setattr(lc, "settle_kinds", settle_kinds)
        with fault.active(client, monkeypatch) if fault is not None and fault.name != "settle" else _nothing():
            sync._settle_link_tlp()
    ok = int(sync.stats.get("link_tlp_errors", 0) or 0) == 0
    results = captured[0].results if captured else []
    if ok:
        settled = {lc.get_kind(k).label for k in (link_tlp.COMPILED_KINDS if kinds is None else kinds)}
        assert {r.kind for r in results} == settled, "the settle ran for these kinds"
    return ok, results


class _nothing:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *a: Any) -> None:
        return None


def _passed_beside(fault: hist.Fault, results: List[lc.CompileResult], kinds: hist.Kinds) -> List[link_tlp.Kind]:
    """The *kinds* that passed in a pass *fault* made fail (none in a scenario of one kind): every kind but the fault's,
    unless the fault hits every kind (2026-12-22)."""
    passed = [k for k in kinds if any(r.kind == lc.get_kind(k).label and r.ok for r in results)]
    if fault.name not in ("refused", "settle"):
        assert passed == [k for k in kinds if k != fault.kind], ("a failed kind fails alone", fault, passed)
    return passed


def _visit(sync, client, driver, kinds: hist.Kinds) -> Dict[link_tlp.Kind, Set[str]]:
    """The visit set of *kinds* the sync's settle will compile (the refs ``_settle_link_tlp`` passes)."""
    levels = client.read_link_levels()
    changed = client.read_link_tlp_changed()
    missing = {ref for refs in levels.missing.values() for ref in refs}
    refs = sorted(set(changed) | missing | set(sync.__dict__.get("_report_nodes_changed") or ()))
    report_refs = sorted(set(changed) | set(refs) | set(sync.__dict__.get("_report_refs_relinked") or ()))
    return hist.visit_uuids(client, driver, sync._run_start, refs, report_refs, kinds)


def _otx_input_changed(inputs: Inputs, change: Change) -> bool:
    """The change wrote a K5 OTX input: an OTX report (changed or deleted) or the OTX attribute of an indicator, an actor
    or a malware (2026-12-23: a CVE's, which a mixed scenario holds too, is none: ``link_kinds.k5_otx_inputs_touched``)."""
    return bool(change.pulses or change.deleted) or any(
        inputs.attrs[u].kind in ("otx_ind", "otx_act", "otx_mal") for u in change.attrs if u in inputs.attrs
    )


def _k5_starts(post: hist.Links, fresh: hist.Links) -> Set[str]:
    """Every K5 start node with a stored or a fresh link."""
    return {s for s, _e in set(post[K5]) | set(fresh[K5])}


def _let_go_levels(client, kind: link_tlp.Kind) -> Set[str]:
    """The levels of the assertions ``cited_report`` of *kind* gives on the current graph."""
    rows = lc.debug_kind(client, kind, {"link_levels": client.read_link_levels()})
    return {a["level"] for row in rows for a in row["assertions"] if a["g"] == "cited_report"}


# --------------------------------------------------------------------------- #
# S2-T6
# --------------------------------------------------------------------------- #


def _rng(name: str, n: int) -> random.Random:
    """The draws of scenario *n* of the set *name* (a kind's do not depend on the other kinds)."""
    return random.Random(SEED * 100 + (999_999 if name == MIXED else int(name[1:]) - 5) * 10_000 + n)


def _first_world(client, raw_driver, rng: random.Random, drawn: hist.Kinds, mixed: bool) -> Tuple[Inputs, Any]:
    """The inputs a scenario starts from, written, and their sync. A mixed scenario is about the effects between kinds,
    so its world is drawn again until every kind states a pair (2026-12-23: a drawn world can miss one by chance, a
    sub-technique whose parent is of the other ATT&CK domain for instance)."""
    for _ in range(50):
        inputs = _inputs(rng, drawn)
        sync = _sync(client)
        _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
        if not mixed:
            return inputs, sync
        levels = {"link_levels": client.read_link_levels()}
        if all(lc.debug_kind(client, kind, levels) for kind in drawn):
            return inputs, sync
        _reset(raw_driver)
    raise AssertionError("no world of 50 states a pair of every kind")


def _scenario(client, raw_driver, monkeypatch, name: str, n: int) -> None:
    """Scenario *n* of the set *name*: *drawn*, the kinds whose inputs the world and its changes hold, and *kinds*, the
    kinds built, settled, read and judged. A kind's scenario draws its own inputs and covers ``hist.scenario_kinds``; a
    mixed one draws the inputs of every kind and covers every kind, its settle called as the sync calls it."""
    mixed = name == MIXED
    drawn = tuple(hist.NAMES.values()) if mixed else hist.named(name)
    kinds = drawn if mixed else hist.scenario_kinds(name)
    settle_kinds = None if mixed else kinds
    rng = _rng(name, n)
    # Each scenario aims at one failure class; a refusal needs lost links in the pass, so it is aimed at twice as often.
    classes = hist.FAULTS if mixed else hist.faults_for(drawn[0])
    classes += ("refused",) if "refused" in classes else ()
    target = classes[n % len(classes)]
    inputs, sync = _first_world(client, raw_driver, rng, drawn, mixed)
    assert _settle(sync, client, monkeypatch, None, settle_kinds)[0], "the first settle"
    assert all(r.ok for r in hist.build(client, kinds)), "the first build"
    if mixed:
        first = hist.own_links(raw_driver, kinds)
        MIXED_LINKED.setdefault(n, set()).update(k for k, kind in hist.NAMES.items() if first[kind])
    gap13: Set[str] = set()
    exact = True  # every pass since the last whole build succeeded, and no partner link waits for a build
    renamed: Set[str] = set()  # the findings that name another CVE since the last whole build
    for _ in range(rng.randint(2, 5)):
        change = Change()
        for _ in range(rng.randint(1, 3)):
            _mutate(rng, inputs, drawn, change)
        if target == "refused":
            for _ in range(2):
                _lose(rng, inputs, change)
        gap13 |= change.gap13
        if drawn[0] in CITING_KINDS:
            LET_GO.setdefault(name, {}).setdefault(n, []).extend(change.let_go)
        sync = _sync(client)
        _write(
            sync, raw_driver, inputs, sorted(change.attrs), sorted(change.pulses), sorted(change.deleted), change.events
        )
        pre = hist.own_links(raw_driver, kinds)
        visit = _visit(sync, client, raw_driver, kinds)
        written = hist.written_starts(raw_driver, sync._run_start, kinds)
        fault = _fault(rng, hist.FAULTS, _one_of(rng, drawn), target)
        ok, results = _settle(sync, client, monkeypatch, fault, settle_kinds)
        _count(name, fault, results, ok, n)
        # 2026-12-26: read after the settle, which first gives each open node the values of its open records only.
        post, fresh = hist.own_links(raw_driver, kinds), hist.fresh_links(client, kinds)
        # A finding's change waits for the build: until then the link by its old CVE id may stay.
        held = {
            k: pairs | {pair for pair in post[k] if renamed & set(pair)}
            for k, pairs in hist.partner_pairs(raw_driver, kinds).items()
        }
        assert hist.snap1(pre, post, fresh, kinds) == [], ("I-snap-1 settle", fault)
        if ok:
            # The settle gives the build's values on its visit set, which holds every start node the run wrote, and
            # leaves no link anywhere more open than fresh (a start node the visit set misses is caught here).
            assert all(written[k] <= visit[k] for k in kinds), "the settle visits every start node written"
            starts = {k: visit[k] | written[k] for k in kinds}
            if K5 in kinds and _otx_input_changed(inputs, change):
                # 2026-12-19 (S2c, owner decision): a run that touched a K5 OTX input settles the whole kind, so
                # every K5 start node has the build's value.
                every = _k5_starts(post, fresh)
                assert every <= visit[K5], ("the whole kind is visited", sorted(every - visit[K5]))
                starts[K5] = every
            assert hist.settled(post, fresh, starts, kinds) == [], "the settle gives the build's values"
            assert hist.snap2(post, fresh, kinds, held) == [], (
                "no link more open than fresh after a clean settle",
                fault,
            )
            for k in (
                {*CITING_KINDS, *TECHNIQUE_KINDS, *CLAIM_KINDS, *TAG_KINDS, *SECTOR_KINDS, *PAIR_KINDS} & set(kinds)
                if exact
                else ()
            ):
                # 2026-12-22: no change drawn here is one the settle of these kinds misses: every link is fresh, visited
                # or not.
                assert hist.differing({k: post[k]}, {k: fresh[k]}) == {}, ("the settle gives the build's links", k)
        else:
            assert fault is not None, "only an injected fault fails the settle"
            assert hist.snap2(post, fresh, kinds, held) == [], ("I-snap-2 settle", fault)
            beside = _passed_beside(fault, results, kinds)
            starts = {k: visit[k] | written[k] for k in beside}
            assert hist.settled(post, fresh, starts, beside) == [], ("a kind beside a failed one settles", fault)
        if drawn[0] in CITING_KINDS:
            LET_GO_LEVELS.setdefault(name, {}).setdefault(n, set()).update(_let_go_levels(client, drawn[0]))
        exact = exact and ok
        if rng.random() < 0.25:
            _partner(rng, raw_driver, inputs, _one_of(rng, drawn))
            exact = False
            ok = False  # a build that cannot plan keeps the settle's values; a new partner link is a build input
        if set(FINDING_KINDS) & set(drawn) and rng.random() < 0.3:
            # A scanner writes a finding between the settle and the build, or gives one another CVE id: it carries no
            # time stamp the settle could see, so the links wait for the next build.
            if rng.random() < 0.5:
                inputs.findings.append((inputs.uuid(), rng.choice(CVES)))
            else:
                at = rng.randrange(len(inputs.findings))
                uuid, cve = inputs.findings[at]
                inputs.findings[at] = (uuid, rng.choice([c for c in CVES if c != cve]))
                renamed.add(uuid)
            _write_findings(raw_driver, inputs)
            FOUND.setdefault(name, set()).add(n)
            exact = False
            ok = False
        if rng.random() < 0.5:
            names = tuple(f for f in ("batch", "refused", "generator", "params") if f in ("batch", "refused") or ok)
            fault = _fault(rng, names, _one_of(rng, drawn), target)
            pre, fresh = hist.own_links(raw_driver, kinds), hist.fresh_links(client, kinds)
            with fault.active(client, monkeypatch) if fault else _nothing():
                results = hist.build(client, kinds)
            post = hist.own_links(raw_driver, kinds)
            built = all(r.ok for r in results)
            _count(name, fault, results, built, n)
            assert hist.snap1(pre, post, fresh, kinds) == [], ("I-snap-1 build", fault)
            if not built:
                assert fault is not None, "only an injected fault fails the build"
                assert hist.snap2(post, fresh, kinds, hist.partner_pairs(raw_driver, kinds)) == [], (
                    "I-snap-2 build",
                    fault,
                )
                for k in _passed_beside(fault, results, kinds):
                    assert hist.differing({k: post[k]}, {k: fresh[k]}) == {}, ("a kind beside a failed one", k, fault)
            exact = built
            if built:
                renamed.clear()
        if mixed:
            MIXED_LINKED.setdefault(n, set()).update(k for k, kind in hist.NAMES.items() if post[kind])
    for what in gap13:
        GAP13.setdefault(name, {}).setdefault(what, set()).add(n)
    # One clean pass (share 1, no fault): hard equality with fresh; a second build writes nothing; 18e = 0. It starts with
    # a sync that finds nothing new, as the run after a failed one does (2026-12-26).
    hist.clean_settings(monkeypatch)
    assert _settle(_misp(inputs).attach(_sync(client)), client, monkeypatch, None, settle_kinds)[0], "the clean settle"
    assert all(r.ok for r in hist.build(client, kinds)), "the clean build"
    incremental = hist.own_links(raw_driver, kinds)
    assert hist.differing(incremental, hist.fresh_links(client, kinds)) == {}, "incremental equals the fresh value"
    assert hist.written(hist.build(client, kinds)) == 0, "a second build writes nothing"
    levels = client.read_link_levels()
    for k in kinds:
        check = lc.check_kind(client, k, {"link_levels": levels})
        assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), (k, check)
    held = hist.partner_pairs(raw_driver, kinds)
    for k, s, e in inputs.partners:
        assert (s, e) in held[k] and (s, e) not in incremental[k], "the pair holds the partner link only"
    if WITHDRAWN in gap13:
        # GAP-13: a node's list keeps a claim its attribute no longer makes, so a rewrite of the final MISP inputs
        # differs by design; 18e = 0 above is the class's assertion.
        return
    nodes = _nodes(raw_driver)
    # Incremental equals fresh: the final inputs written once (attributes in a shuffled order) and settled, the kinds
    # built once in a shuffled order.
    _reset(raw_driver)
    attrs = sorted(inputs.attrs)
    rng.shuffle(attrs)
    sync = _sync(client)
    _write(sync, raw_driver, inputs, attrs, sorted(inputs.pulses), [])
    assert _settle(sync, client, monkeypatch, None, settle_kinds)[0], "the fresh graph's settle"
    for pair in inputs.partners:
        _write_partner(raw_driver, pair)
    order = list(kinds)
    rng.shuffle(order)
    assert all(r.ok for r in hist.build(client, order)), "the fresh build"
    # 2026-12-24 (S4): a node whose last record was deleted stays in the graph without a source; a fresh one never has it.
    left = set(nodes) - set(_nodes(raw_driver))
    assert not any(nodes[u] for u in left), "a node a fresh build does not write has no source left"
    kept = {k: {pair: p for pair, p in links.items() if not left & set(pair)} for k, links in incremental.items()}
    assert hist.differing(hist.own_links(raw_driver, kinds), kept) == {}, "incremental equals fresh"


@pytest.mark.parametrize("n", range(SCENARIOS))
@pytest.mark.parametrize("name", FUZZED)
def test_s2_t6_fuzz_one_kind_at_a_time(client, raw_driver, monkeypatch, name, n):
    _scenario(client, raw_driver, monkeypatch, name, n)


@pytest.mark.parametrize("n", range(MIXED_SCENARIOS if MIXED in SETS else 0))
def test_s2_t6_fuzz_of_every_kind_in_one_graph(client, raw_driver, monkeypatch, n):
    """2026-12-22: the effects between kinds, which a one-kind scenario cannot show: a kind's pass on a graph that holds
    the links, partner links and inputs of the others, a fault of one kind beside the clean passes of the rest, and the
    settle as the sync calls it."""
    _scenario(client, raw_driver, monkeypatch, MIXED, n)


def test_s2_t6_the_mixed_scenarios_linked_every_kind():
    """After the mixed scenarios (file order): every one of them held links of every kind."""
    if not MIXED_LINKED:
        pytest.skip("no mixed scenario ran")
    assert {
        n: sorted(set(hist.NAMES) - linked) for n, linked in MIXED_LINKED.items() if linked != set(hist.NAMES)
    } == {}


@pytest.mark.parametrize("name", FUZZED)
def test_s2_t6_the_table_of_shared_inputs_is_what_the_worlds_state(client, raw_driver, name):
    """``hist.SHARED_INPUTS`` (2026-12-22): in worlds drawn and changed as the scenarios of *name* draw and change them,
    the kinds whose generators state a pair are those a scenario of *name* covers: its own, or it judges nothing, and
    every other kind that shares its inputs, or its scenarios would leave links of that kind unjudged."""
    drawn = hist.named(name)
    stated: Set[str] = set()
    for n in range(5):
        rng = _rng(name, n)
        inputs = _inputs(rng, drawn)
        for _ in range(6):
            _mutate(rng, inputs, drawn, Change())
        _reset(raw_driver)
        _write(_sync(client), raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
        levels = {"link_levels": client.read_link_levels()}
        stated |= {other for other, kind in hist.NAMES.items() if lc.debug_kind(client, kind, levels)}
    assert tuple(k for other, k in hist.NAMES.items() if other in stated) == hist.scenario_kinds(name), sorted(stated)


@pytest.mark.parametrize("name", [name for name in FUZZED if hist.NAMES[name] in TECHNIQUE_KINDS])
def test_s2_t6_the_technique_worlds_state_pairs_by_every_input(client, raw_driver, name):
    """2026-12-23: in worlds drawn as the scenarios of *name* draw them, each input states a pair: ATT&CK's list, a
    report, a curated claim and, for an actor, a technique tag on an attribute with a report ref and on one without. A
    list, a report and a claim each named a technique by a revoked id."""
    kind = hist.NAMES[name]
    stated: Set[Tuple[str, str]] = set()
    cited: Set[Tuple[str, str]] = set()
    for n in range(10):
        _reset(raw_driver)
        inputs = _inputs(_rng(name, n), (kind,))
        _write(_sync(client), raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
        for row in lc.debug_kind(client, kind, {"link_levels": client.read_link_levels()}):
            stated |= {(a["g"], a["kind"]) for a in row["assertions"]}
            cited |= {(a["g"], a["kind"]) for a in row["assertions"] if a["cited"] == ["T1086"]}
    by_id = {({"K13": "g5", "K15": "g6"}[name], "F"), ("report_join", "R"), ("facts", "C")}
    tags = {("facts", "F"), ("facts", "R")} if name == "K13" else set()
    assert stated == by_id | tags
    assert by_id <= cited


@pytest.mark.parametrize("name", [name for name in FUZZED if hist.NAMES[name] in CLAIM_KINDS])
def test_s2_t6_the_claim_worlds_state_pairs_by_every_input(client, raw_driver, name):
    """2026-12-23: in worlds drawn as the scenarios of *name* draw them, a curated claim states a pair, open and
    restricted, and ATT&CK's list does (K3, K4), a pair of them by both."""
    kind = hist.NAMES[name]
    stated: Set[Tuple[str, str]] = set()
    claims: Set[bool] = set()
    both = 0
    for n in range(10):
        _reset(raw_driver)
        inputs = _inputs(_rng(name, n), (kind,))
        _write(_sync(client), raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
        for row in lc.debug_kind(client, kind, {"link_levels": client.read_link_levels()}):
            of_pair = {(a["g"], a["kind"]) for a in row["assertions"]}
            stated |= of_pair
            both += len(of_pair) == 2
            claims |= {a["level"] in link_tlp.PUBLIC_TLP for a in row["assertions"] if a["kind"] == "C"}
    lists = {"K3": {("g2b", "F")}, "K4": {("g2c", "F")}}.get(name, set())
    assert stated == {("facts", "C")} | lists and claims == {True, False}
    assert both or not lists


@pytest.mark.parametrize("name", [name for name in FUZZED if hist.NAMES[name] in TAG_KINDS])
def test_s2_t6_the_tag_worlds_state_pairs_of_every_level(client, raw_driver, name):
    """2026-12-23: in worlds drawn as the scenarios of *name* draw them, a CVE tag states a pair, open and restricted;
    for K8 one tag states the links to both findings of a CVE."""
    kind = hist.NAMES[name]
    stated: Set[Tuple[str, str]] = set()
    is_open: Set[bool] = set()
    several = 0
    for n in range(10):
        _reset(raw_driver)
        inputs = _inputs(_rng(name, n), (kind,))
        _write(_sync(client), raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
        ends: Dict[Tuple[str, str], Set[str]] = {}
        cve_of = dict(inputs.findings)
        for row in lc.debug_kind(client, kind, {"link_levels": client.read_link_levels()}):
            stated |= {(a["g"], a["kind"]) for a in row["assertions"]}
            is_open |= {a["level"] in link_tlp.PUBLIC_TLP for a in row["assertions"]}
            ends.setdefault((row["start_uuid"], cve_of.get(row["end_uuid"], "")), set()).add(row["end_uuid"])
        several += sum(len(x) > 1 for (_s, cve), x in ends.items() if cve)
    assert stated == {("facts", "F")} and is_open == {True, False}
    assert bool(several) == (name == "K8")


@pytest.mark.parametrize("name", [name for name in FUZZED if hist.NAMES[name] in SECTOR_KINDS])
def test_s2_t6_the_sector_worlds_state_pairs_by_every_input(client, raw_driver, name):
    """2026-12-23: in worlds drawn as the scenarios of *name* draw them, a sector a report states, one it does not and one
    of no report each state a pair, open and restricted, and so does a sector tag (K17, K22, K21)."""
    kind = hist.NAMES[name]
    stated: Set[Tuple[str, str, str]] = set()
    is_open: Set[bool] = set()
    for n in range(10):
        _reset(raw_driver)
        inputs = _inputs(_rng(name, n), (kind,))
        _write(_sync(client), raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
        for row in lc.debug_kind(client, kind, {"link_levels": client.read_link_levels()}):
            stated |= {(a["g"], a["kind"], a["label"]) for a in row["assertions"]}
            is_open |= {a["level"] in link_tlp.PUBLIC_TLP for a in row["assertions"]}
    guess = "zone_classification"
    wanted = {("zones", "R", "advisory_sector"), ("zones", "F", guess)}
    if kind[0] == "TARGETS":
        wanted = {("zones", "R", "otx_industries"), ("zones", "R", guess), ("zones", "F", guess)}
    assert stated == wanted | ({("facts", "F", guess)} if kind in (K17, K22, K21) else set())
    assert is_open == {True, False}


@pytest.mark.parametrize("name", [name for name in FUZZED if hist.NAMES[name] in FINDING_KINDS])
def test_s2_t6_the_scenarios_drew_findings_between_a_settle_and_a_build(name):
    """After the scenarios (file order)."""
    if SCENARIOS < 20:
        pytest.skip("a few scenarios may draw none")
    assert len(FOUND.get(name, set())) >= SCENARIOS // 4


@pytest.mark.parametrize("name", [name for name in FUZZED if hist.NAMES[name] in CITING_KINDS])
def test_s2_t6_the_scenarios_drew_indicators_their_report_let_go_of(name):
    """After the scenarios (file order; 2026-12-22, 2026-12-23 for K12): pulses dropped indicators that still cite them in
    at least a quarter of the kind's scenarios, and links that rest on such a record were read open and closed."""
    ran = sorted(LET_GO_LEVELS.get(name) or ())
    if not ran:
        pytest.skip(f"no {name} scenario ran")
    dropped = [n for n in ran if LET_GO[name].get(n)]
    levels = set().union(*LET_GO_LEVELS[name].values())
    print(
        f"{name}: {len(ran)} scenarios, {len(dropped)} with a pulse that let go of a citing indicator, levels {levels}"
    )
    if len(ran) >= 10:
        assert len(dropped) * 4 >= len(ran), dropped
        assert levels & link_tlp.PUBLIC_TLP and levels - link_tlp.PUBLIC_TLP, levels


def test_s2_t6_every_failure_class_occurred_often_enough_for_the_gate():
    """After the scenarios (this test runs after them in file order): the count of scenarios each failure class
    occurred in (a fault that fired: its pass failed with its stage, ``link_compiler_history.fired``), per kind, and
    those each GAP-13 input class was drawn in, written to ``EDGEGUARD_LINK_FUZZ_REPORT`` when set; at the gate's size
    (200 per kind) each class of G1 that can hit the kind (``hist.faults_for``) occurred in at least 20 scenarios of
    every kind that ran (G1). A kind whose world holds ATT&CK's own objects only draws no edited value
    (``_edit_value``: ATT&CK's objects keep theirs), so it is not asked for one."""
    label = {name: lc.get_kind(hist.NAMES[name]).label for name in FUZZED}
    counts = {
        label[name]: {f: len(OCCURRED.get(name, {}).get(f, ())) for f in hist.faults_for(hist.NAMES[name])}
        for name in FUZZED
    }
    classes = {
        name: (
            *(c for c in GAP13_CLASSES if c != EDITED or hist.NAMES[name] not in ATTACK_ONLY_KINDS),
            *((WITHDRAWN,) if name in hist.NODE_LIST_KINDS else ()),
        )
        for name in FUZZED
    }
    gap13 = {label[name]: {c: len(GAP13.get(name, {}).get(c, ())) for c in classes[name]} for name in FUZZED}
    path = os.getenv("EDGEGUARD_LINK_FUZZ_REPORT")
    if path:
        report: Dict[str, Any] = {"scenarios_per_kind": SCENARIOS, "occurred": counts, "gap13": gap13}
        if MIXED in SETS:
            fired = {f: len(OCCURRED.get(MIXED, {}).get(f, ())) for f in hist.FAULTS}
            report["mixed"] = {"scenarios": MIXED_SCENARIOS, "occurred": fired}
        Path(path).write_text(json.dumps(report, indent=2))
    if MIXED in SETS and MIXED_SCENARIOS >= G1_MIXED_SCENARIOS:
        mixed = {f: len(OCCURRED.get(MIXED, {}).get(f, ())) for f in hist.FAULTS}
        assert all(n > 0 for n in mixed.values()), ("each class fired in the mixed scenarios", mixed)
    if SCENARIOS < G1_SCENARIOS:
        pytest.skip(f"{SCENARIOS} scenarios per kind; the gate's count needs {G1_SCENARIOS}")
    for kind, per_class in counts.items():
        asked = [f for f in hist.G1_FAULTS if f in per_class]
        assert {"batch", "generator", "settle"} <= set(asked), (kind, asked)
        assert all(per_class[f] >= G1_PER_CLASS for f in asked), (kind, per_class)
    assert all(n > 0 for per_class in gap13.values() for n in per_class.values()), gap13


# --------------------------------------------------------------------------- #
# The slice goal (G3a, G3b) on a graph the sync, the settle and the build wrote
# --------------------------------------------------------------------------- #


def _vfb():
    spec = importlib.util.spec_from_file_location("vfb_fuzz_live", ROOT / "scripts" / "verify_fresh_baseline.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_slice_goal_on_a_graph_the_sync_the_settle_and_the_build_wrote(client, raw_driver, monkeypatch):
    """Every compiled kind from synthetic MISP records, amber and white, with partner links and an alias merge: after
    the sync (with its settle) and the build, check 18e reports 0 defects for K5-K7 and a second build writes no link
    of them."""
    import enrichment_jobs

    rng = random.Random(SEED)
    inputs = Inputs()
    for kind in KINDS:
        pulses = dict(inputs.pulses)
        _inputs(rng, (kind,), inputs)
        for pid, pulse in pulses.items():  # one pulse names the ends of every kind
            have = inputs.pulses[pid]
            for name in ("indicators", "cves", "malware"):
                setattr(have, name, sorted(set(getattr(have, name)) | set(getattr(pulse, name))))
            have.adversary = have.adversary or pulse.adversary
    # Fixed parts whatever the draw: one white and one amber pulse of every kind's ends, and the levels of the
    # attributes the amber pulse cites.
    inputs.pulses[PIDS[0]].tlp, inputs.pulses[PIDS[1]].tlp = "white", "amber"
    for pid in PIDS[:2]:
        p = inputs.pulses[pid]
        p.indicators, p.cves = sorted(set(p.indicators) | {DOMAINS[0]}), sorted(set(p.cves) | {CVES[0]})
        p.malware, p.adversary = sorted(set(p.malware) | {FAMILIES[0]}), ACTORS[0]
    # A duplicate actor the alias merge folds into its canonical node (the reference names it a synonym).
    reference = load_canonical_reference()
    synonym = next(name for name, key in sorted(reference.owners.items()) if key == ACTORS[0] and name != key)
    dup = Attr(inputs.uuid(), "otx_act", synonym, "333", "amber", {"pid": PIDS[1]})
    inputs.attrs[dup.uuid] = dup
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
    _cypher(raw_driver, "MATCH (a:ThreatActor {name: $n}) SET a.source = ['alienvault_otx']", n=synonym)
    assert _settle(sync, client, monkeypatch, None, None)[0], "the settle"
    assert all(r.ok for r in hist.build(client, KINDS)), "the build"
    for kind in KINDS:
        _partner(rng, raw_driver, inputs, kind)
    merged = enrichment_jobs.merge_alias_duplicate_actors(client)
    _label_all(raw_driver)
    assert merged.get("merged", 0) >= 1 and not merged.get("errors"), merged
    assert not _cypher(raw_driver, "MATCH (a:ThreatActor {name: $n}) RETURN a", n=synonym), "the duplicate is gone"
    assert all(r.ok for r in hist.build(client, KINDS)), "the build after the merge"
    links = hist.own_links(raw_driver, KINDS)
    levels = {link_tlp.level_of(p.get("tlp") or "white") for k in KINDS for p in links[k].values()}
    assert {"white", "amber"} <= levels, "amber and white links"
    assert all(links[k] for k in KINDS), "every kind is linked"
    # G3b: a second build writes no link of K5-K7.
    assert hist.written(hist.build(client, KINDS)) == 0, "a second build writes nothing"
    # G3a: check 18e, through the acceptance script, reports no defect.
    vfb = _vfb()

    def post(statement: str, p: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, p or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    checks = {c["check"]: c for c in rep.checks}
    assert checks["links_match_their_records"]["ok"] is True, copy.deepcopy(checks["links_match_their_records"])
    detail = str(checks["links_match_their_records"])
    assert all(lc.get_kind(k).label in detail for k in link_tlp.COMPILED_KINDS), "18e judged every compiled kind"
    for k in KINDS:
        check = lc.check_kind(client, k, {"link_levels": client.read_link_levels()})
        assert check["own"] > 0 and all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check
    # 2026-12-19 (S2c, owner decision): check 13b judges the same graph (no attribution rests on or names a pulse
    # naming several actors), and judges it: the graph holds same-pulse attributions and recorded pulses.
    rep = vfb.run_checks(False, False)
    (b13,) = [c for c in rep.checks if c["check"] == "attribution_from_single_actor_reports"]
    assert b13["ok"] is True, copy.deepcopy(b13)


# --------------------------------------------------------------------------- #
# The report phase notes the refs it relinked or deleted (0.7.2)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("change", ["members", "deleted"])
def test_the_report_phase_notes_the_refs_it_relinked_and_deleted(client, raw_driver, monkeypatch, change):
    """Pulse P lists indicator d0 and CVE c0, whose OTX records cite another pulse Q (both reports exist, so no ref is
    missing and no record cites P): their K7 link rests on P's report links alone. A run whose report phase rewrites
    P's members without d0 (the link pass, ``_write_planned_report_links``), or deletes P's node (the reconcile,
    ``_reconcile_reports``), is seen by the settle only through the refs the phase noted: the link goes at that
    settle."""
    p, q = PIDS[0], PIDS[1]
    inputs = Inputs()
    for what, value in (("otx_ind", DOMAINS[0]), ("otx_cve", CVES[0])):
        attr = Attr(inputs.uuid(), what, value, str(300 + inputs.serial + 1), "white", {"pulse_id": q})
        inputs.attrs[attr.uuid] = attr
    inputs.pulses[p] = Pulse(p, "white", indicators=[DOMAINS[0]], cves=[CVES[0]])
    inputs.pulses[q] = Pulse(q, "white", indicators=[DOMAINS[3]])
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
    assert _settle(sync, client, monkeypatch, None, KINDS)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    assert len(hist.own_links(raw_driver, KINDS)[K7]) == 1, "the report join links d0 and c0"
    sync = _sync(client)
    if change == "members":
        inputs.pulses[p].indicators = [DOMAINS[3]]
        _write(sync, raw_driver, inputs, [], [p], [])
    else:
        del inputs.pulses[p]
        _write(sync, raw_driver, inputs, [], [], [p])
    assert f"alienvault_otx:{p}" in sync.__dict__.get("_report_refs_relinked", set()), "the phase noted P"
    assert hist.written_starts(raw_driver, sync._run_start, KINDS)[K7] == set(), "no item edge was written"
    ok, results = _settle(sync, client, monkeypatch, None, KINDS)
    assert ok
    assert hist.own_links(raw_driver, KINDS)[K7] == {}, "the settle visited d0 through P"
    assert hist.written(hist.build(client, KINDS)) == 0, "the settle's values equal the next build's"


def test_a_new_report_node_reaches_the_records_that_cite_it(client, raw_driver, monkeypatch):
    """d0's one amber record cites P and Q. P is white and names c0 and the technique; Q has no node, so it reads amber
    and explains the record's level: the links to both are open. Then Q's node comes, white, listing another indicator
    and naming nothing: nothing explains the record any more, so P's ref is raised to amber. The settle of that run
    writes no item edge of d0 and no link leads from Q to it; it visits d0 because d0's record cites Q."""
    p, q = PIDS[0], PIDS[1]
    kinds = hist.named("K7", "K12")
    inputs = Inputs()
    _add(inputs, "mit_tec", IMPLEMENTED[0], "white", {})
    _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p})
    _add(inputs, "otx_ind", DOMAINS[0], "amber", {"pulse_id": p, "report_ids": [q]})
    named = {"cves": [CVES[0]], "techniques": [IMPLEMENTED[0]]}
    inputs.pulses[p] = Pulse(p, "white", indicators=[DOMAINS[0]], **named)
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), [p], [])
    assert _settle(sync, client, monkeypatch, None, kinds)[0]
    assert all(r.ok for r in hist.build(client, kinds))

    def links() -> List[Tuple[Any, Any]]:
        own = hist.own_links(raw_driver, kinds)
        assert [len(own[k]) for k in kinds] == [1, 1]
        return [(x["source_refs"], x.get("restricted_refs")) for k in kinds for x in own[k].values()]

    ref = f"alienvault_otx:{p}"
    assert links() == [([ref], None)] * 2, "open: Q explains the record's level"
    sync = _sync(client)
    inputs.pulses[q] = Pulse(q, "white", indicators=[DOMAINS[3]])
    _write(sync, raw_driver, inputs, [], [q], [])
    assert hist.written_starts(raw_driver, sync._run_start, kinds) == dict.fromkeys(kinds, set())
    assert _settle(sync, client, monkeypatch, None, kinds)[0]
    assert links() == [([], [f"amber|{ref}"])] * 2, "the settle visited d0"
    assert hist.written(hist.build(client, kinds)) == 0, "the settle's values equal the next build's"


# --------------------------------------------------------------------------- #
# S2-T8 through the sync: amber end to end per kind, with an open sibling
# --------------------------------------------------------------------------- #

# The acceptance checks S2-T8 names. 18b judges curated claims and 18c the two OTX technique kinds: neither reaches
# K5-K7, so they must only not fail; the others judge the open sibling link or the amber one and must pass.
S2_T8_JUDGED = {
    "17z1": "feed_links_rest_on_an_open_record",
    "17z2": "source_refs_name_open_records_only",
    "18a": "restricted_lists_well_formed",
    "18e": "links_match_their_records",
    "18f": "link_inputs_well_formed",
}
S2_T8_NOT_JUDGED = {"18b": "curated_claim_levels", "18c": "feed_link_levels_follow_records"}


def _s2_t8_inputs(kind: link_tlp.Kind) -> Inputs:
    """An amber pulse naming pair 0 of the kind's ends, a white pulse naming pair 1, and a second amber pulse naming
    pair 1 too, with OTX attributes at their pulse's level citing it: one amber link and one open sibling that carries
    a restricted entry (the link 17z1 and 17z2 judge)."""
    inputs = Inputs()
    amber, white, amber2 = PIDS[1], PIDS[0], PIDS[2]

    def add(what: str, value: str, level: str, pid: str) -> None:
        meta = {"pulse_id": pid} if what in ("otx_ind", "otx_cve") else {"pid": pid}
        attr = Attr(inputs.uuid(), what, value, str(300 + inputs.serial + 1), level, meta)
        inputs.attrs[attr.uuid] = attr

    for i, (pid, level) in enumerate(((amber, "amber"), (white, "white"))):
        if kind == K5:
            add("otx_mal", FAMILIES[i], level, pid)
            add("otx_act", ACTORS[i], level, pid)
        elif kind == K6:
            add("otx_ind", DOMAINS[i], level, pid)
            add("otx_mal", FAMILIES[i], level, pid)
        else:
            add("otx_ind", DOMAINS[i], level, pid)
            add("otx_cve", CVES[i], level, pid)
    for i, (pid, level) in enumerate(((amber, "amber"), (white, "white"), (amber2, "amber"))):
        pulse, j = Pulse(pid, level), min(i, 1)
        if kind == K5:
            pulse.malware, pulse.adversary = [FAMILIES[j]], ACTORS[j]
        elif kind == K6:
            pulse.indicators, pulse.malware = [DOMAINS[j]], [FAMILIES[j]]
        else:
            pulse.indicators, pulse.cves = [DOMAINS[j]], [CVES[j]]
        inputs.pulses[pid] = pulse
    return inputs


@pytest.mark.parametrize("kind", KINDS, ids=["K5", "K6", "K7"])
def test_s2_t8_amber_end_to_end_through_the_sync_the_settle_and_the_build(client, raw_driver, monkeypatch, kind):
    """S2-T8 (GC-P-AMBER) on the real writers: the MISP attributes and the OTX reports of two amber pulses and a white
    one (``_s2_t8_inputs``) go through the sync (``parse_attribute``, ``sync_to_neo4j``, the report phase's link
    pass), its settle and the build. The amber pair's link holds no amber ref in ``source_refs`` (only
    ``restricted_refs``), the white one is open with the second amber pulse as its restricted entry, the build after
    the settle writes nothing, and 17z1, 17z2, 18a, 18e and 18f pass on the graph (18b and 18c judge no link of K5-K7:
    not False)."""
    inputs = _s2_t8_inputs(kind)
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
    ok, _results = _settle(sync, client, monkeypatch, None, KINDS)
    assert ok, "the settle"
    settled = hist.own_links(raw_driver, KINDS)[kind]
    assert hist.written(hist.build(client, KINDS)) == 0, "the build after the settle writes nothing"
    links = hist.own_links(raw_driver, KINDS)[kind]
    assert links == settled and len(links) == 2, links
    amber_ref, white_ref = f"alienvault_otx:{PIDS[1]}", f"alienvault_otx:{PIDS[0]}"
    amber2_ref = f"alienvault_otx:{PIDS[2]}"
    by_level = {str(p.get("tlp") or "clear").lower(): p for p in links.values()}
    assert set(by_level) == {"amber", "clear"}, sorted(by_level)
    amber_link, open_link = by_level["amber"], by_level["clear"]
    assert amber_ref not in (amber_link.get("source_refs") or [])
    assert f"amber|{amber_ref}" in (amber_link.get("restricted_refs") or [])
    assert (open_link.get("source_refs"), open_link.get("restricted_refs")) == ([white_ref], [f"amber|{amber2_ref}"])
    for other in set(KINDS) - {kind}:
        assert hist.own_links(raw_driver, KINDS)[other] == {}, "no other kind's link"
    vfb = _vfb()

    def post(statement: str, p: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, p or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    checks = {c["check"]: c for c in rep.checks}
    for number, name in S2_T8_JUDGED.items():
        assert checks[name]["ok"] is True, (number, copy.deepcopy(checks[name]))
    for number, name in S2_T8_NOT_JUDGED.items():
        assert checks[name]["ok"] is not False, (number, copy.deepcopy(checks[name]))


# --------------------------------------------------------------------------- #
# Check 13b reads the records' several-actor marks (S2-3.1)
# --------------------------------------------------------------------------- #


def test_13b_follows_a_withdrawn_several_actor_mark_as_the_compiler_does(client, raw_driver, monkeypatch):
    """Indicator d1's OTX record marks pulse P as naming several actors (``sap``); P's report and the actors' records
    name turla alone, and indicator d0 states the pair fuzzfam-a::turla::P. A later run re-syncs d1 without the mark:
    the records no longer mark P (nor does the node list ``several_actor_pulses``, which follows them), so the settle
    writes fuzzfam-a -> turla citing P, and check 13b, reading the records as the compiler does, passes on it."""
    p = PIDS[0]
    inputs = Inputs()

    def add(what: str, value: str, meta: Dict[str, Any]) -> Attr:
        attr = Attr(inputs.uuid(), what, value, str(300 + inputs.serial + 1), "white", meta)
        inputs.attrs[attr.uuid] = attr
        return attr

    add("otx_mal", FAMILIES[0], {"pid": p})
    add("otx_act", ACTORS[0], {"pid": p})
    add("otx_ind", DOMAINS[0], {"pulse_id": p, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p}"]})
    marked = add("otx_ind", DOMAINS[1], {"pulse_id": p, "sap": [p]})
    inputs.pulses[p] = Pulse(p, "white", malware=[FAMILIES[0]], adversary=ACTORS[0])
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
    assert _settle(sync, client, monkeypatch, None, KINDS)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    assert hist.own_links(raw_driver, KINDS)[K5] == {}, "P names several actors: no attribution"
    node_list = "MATCH (i:Indicator {value: $v}) RETURN i.several_actor_pulses AS l"
    assert _cypher(raw_driver, node_list, v=DOMAINS[1]) == [{"l": [p]}]
    marked.meta = {"pulse_id": p}
    sync = _sync(client)
    _write(sync, raw_driver, inputs, [marked.uuid], [], [])
    assert _settle(sync, client, monkeypatch, None, KINDS)[0]
    links = hist.own_links(raw_driver, KINDS)[K5]
    assert [v.get("source_refs") for v in links.values()] == [[f"alienvault_otx:{p}"]], "the settle wrote the link"
    assert hist.written(hist.build(client, KINDS)) == 0
    assert _cypher(raw_driver, node_list, v=DOMAINS[1]) == [{"l": None}], "the withdrawn mark left the node too"
    vfb = _vfb()

    def post(statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, params or {})]

    monkeypatch.setattr(vfb, "_post", post)
    assert vfb._marked_records().get("pulses") == [], "the records mark no pulse"
    rep = vfb.run_checks(False, False)
    (check,) = [c for c in rep.checks if c["check"] == "attribution_from_single_actor_reports"]
    assert check["ok"] is True and check["detail"]["links"] == 1, copy.deepcopy(check)
    assert check["detail"]["pulses_marked_on_indicators"] == 0
    # With the mark still read, the same graph would fail.
    (old,) = post(
        vfb.ATTRIBUTION_CHECK_QUERY,
        {"several": [p], "otx_ref_prefix": vfb.OTX_REPORT_REF_PREFIX, "feeds": list(vfb.REPORT_ATTRIBUTION_FEEDS)},
    )
    assert old["resting_on_several_actor_reports"] == 1


# --------------------------------------------------------------------------- #
# The settle reaches a pair-carrying indicator's link whatever the run did to it (0.7.2, 0.8)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("case", ["pair dropped", "re-tagged red, per-run read fails", "re-tagged red, lookup fails"])
def test_the_settle_reaches_the_link_of_a_pair_carrying_indicator(client, raw_driver, monkeypatch, case):
    """fuzzfam-a -> turla rests on indicator d0's OTX pair fuzzfam-a::turla::P (white). A later run re-syncs d0:

    * without the pair (``pa`` dropped; P still its pulse): no pair-table row names d0 any more, but P is one of the
      touched indicator's pulses, so the settle visits the link that cites P and deletes it;
    * re-tagged red while K5's per-run read fails (the canonical reference or the pair table unreadable), or while its
      lookup fails: the kind fails and closes the superset of its visit set it can read without those values (every
      own link with an OTX assertion), so no link stays more open than fresh (I-snap-2)."""
    p = PIDS[0]
    inputs = Inputs()

    def add(what: str, value: str, meta: Dict[str, Any]) -> Attr:
        attr = Attr(inputs.uuid(), what, value, str(300 + inputs.serial + 1), "white", meta)
        inputs.attrs[attr.uuid] = attr
        return attr

    add("otx_mal", FAMILIES[0], {"pid": p})
    add("otx_act", ACTORS[0], {"pid": p})
    carrier = add("otx_ind", DOMAINS[0], {"pulse_id": p, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p}"]})
    inputs.pulses[p] = Pulse(p, "white")
    sync = _sync(client)
    _write(sync, raw_driver, inputs, sorted(inputs.attrs), sorted(inputs.pulses), [])
    assert _settle(sync, client, monkeypatch, None, KINDS)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (before,) = hist.own_links(raw_driver, KINDS)[K5].values()
    assert before.get("source_refs") == [f"alienvault_otx:{p}"] and not before.get("tlp"), before
    fault = None
    if case == "pair dropped":
        carrier.meta = {"pulse_id": p}
    else:
        carrier.level = "red"
        fault = hist.Fault("params" if "per-run" in case else "lookup", K5)
    sync = _sync(client)
    _write(sync, raw_driver, inputs, [carrier.uuid], [], [])
    fresh = hist.fresh_links(client, KINDS)
    ok, results = _settle(sync, client, monkeypatch, fault, KINDS)
    post = hist.own_links(raw_driver, KINDS)
    assert hist.snap2(post, fresh, KINDS) == [], "no link more open than fresh"
    if fault is None:
        assert ok and post[K5] == {} and fresh[K5] == {}, "the settle deleted the link no record states"
    else:
        assert not ok and hist.fired(fault, results), "the kind failed"
        (closed,) = post[K5].values()
        assert not closed.get("source_refs") and closed.get("tlp"), "the link took the closed form"


# --------------------------------------------------------------------------- #
# K5's whole-kind settle (2026-12-19, S2c, owner decision): a run that touched a K5 OTX input settles every K5 start
# node, so the stored links equal fresh after a clean settle, whichever way the change moved them (B4, B5)
# --------------------------------------------------------------------------- #


def _add(inputs: Inputs, what: str, value: str, level: str, meta: Dict[str, Any], tags: Optional[List[str]] = None):
    attr = Attr(inputs.uuid(), what, value, str(300 + inputs.serial + 1), level, meta, list(tags or []))
    inputs.attrs[attr.uuid] = attr
    return attr


def _sync_run(client, raw_driver, monkeypatch, inputs: Inputs, attrs=None, pulses=None) -> Tuple[bool, Any]:
    """One sync run (its writes and its settle): whether the settle succeeded, and the K5 visit count."""
    sync = _sync(client)
    _write(
        sync,
        raw_driver,
        inputs,
        sorted(inputs.attrs) if attrs is None else attrs,
        sorted(inputs.pulses) if pulses is None else pulses,
        [],
    )
    ok, results = _settle(sync, client, monkeypatch, None, KINDS)
    by_label = {r.kind: r for r in results}
    return ok, by_label[lc.get_kind(K5).label].stats.get("nodes")


def _k5_equals_fresh(client, raw_driver) -> hist.Links:
    post, fresh = hist.own_links(raw_driver, [K5]), hist.fresh_links(client, [K5])
    assert hist.differing(post, fresh) == {}, "the stored K5 links equal fresh, both ways"
    return post


@pytest.mark.parametrize("case", ["only input", "an amber record keeps it", "the malware cites the pulse"])
def test_b4_a_pair_dropped_from_a_pulse_its_malware_does_not_cite(client, raw_driver, monkeypatch, case):
    """fuzzfam-a -> turla rests on indicator d0's pid-less pair fuzzfam-a::turla in pulse P1, which the malware's own
    OTX record does not cite (it cites P2): no path from d0 reaches the malware. d0 is re-synced without the pair. The
    whole-kind settle gives the fresh value at that settle: the link goes (only input), takes the amber record's
    level (an amber record of d1 states the pair too), or goes when the malware cites P1 (the control)."""
    p1, p2, p3, p4 = PIDS
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p1 if case == "the malware cites the pulse" else p2})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p3})
    d0 = _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p1, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}"]})
    if case == "an amber record keeps it":
        _add(inputs, "otx_ind", DOMAINS[1], "amber", {"pulse_id": p4, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}"]})
    for p in PIDS:
        inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (before,) = hist.own_links(raw_driver, KINDS)[K5].values()
    assert not before.get("tlp"), "an open link"
    d0.meta = {"pulse_id": p1}
    ok, nodes = _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[d0.uuid], pulses=[])
    assert ok and nodes >= 1
    after = _k5_equals_fresh(client, raw_driver)[K5]
    if case == "an amber record keeps it":
        (link,) = after.values()
        assert link.get("tlp") and not link.get("source_refs"), "the amber record's level"
    else:
        assert after == {}, "no record states the pair"
    assert hist.written(hist.build(client, KINDS)) == 0, "the settle's values equal the next build's"


@pytest.mark.parametrize("fact", [False, True], ids=["no tag fact", "a tag fact cites the pulse"])
def test_b5_a_pulse_leaves_the_several_actor_set(client, raw_driver, monkeypatch, fact):
    """Pulse P1 lists fuzzfam-a with adversary turla, and actors turla and kimsuky cite it: it names several actors,
    so no K5 attribution rests on it (the pair fuzzfam-a::turla::P1 of indicator d0 in pulse P2 included; with
    *fact*, the malware's hand-added threat-actor tag too, owner decision 2026-12-19). Kimsuky's record moves to P4:
    P1 names one actor, and the whole-kind settle opens the link at that settle (stored equals fresh), though no
    node the run wrote reaches the malware."""
    p1, p2, _p3, p4 = PIDS
    inputs = Inputs()
    tags = [f"threat-actor:{ACTORS[0]}"] if fact else []
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p1}, tags)
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p1})
    kimsuky = _add(inputs, "otx_act", ACTORS[1], "white", {"pid": p1})
    _add(
        inputs,
        "otx_ind",
        DOMAINS[0],
        "amber" if fact else "white",
        {"pulse_id": p2, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p1}"]},
    )
    inputs.pulses[p1] = Pulse(p1, "white", malware=[FAMILIES[0]], adversary=ACTORS[0])
    inputs.pulses[p4] = Pulse(p4, "white", adversary=ACTORS[1])
    inputs.pulses[p2] = Pulse(p2, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    ref = f"alienvault_otx:{p1}"
    for link in hist.own_links(raw_driver, KINDS)[K5].values():
        cited = set(link.get("source_refs") or []) | {
            str(x).split("|", 1)[-1] for x in link.get("restricted_refs") or []
        }
        assert ref not in cited, "no attribution cites the several-actor pulse"
    kimsuky.meta = {"pid": p4}
    ok, _nodes = _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[kimsuky.uuid], pulses=[])
    assert ok
    after = _k5_equals_fresh(client, raw_driver)[K5]
    malware = _node_uuid(raw_driver, "Malware", "name", FAMILIES[0])
    actor = _node_uuid(raw_driver, "ThreatActor", "name", ACTORS[0])
    link = after[(malware, actor)]
    if fact:  # d0's amber record raises P1's assertion: the link cites P1 on its restricted side
        assert link.get("restricted_refs") == [f"amber|{ref}"] and link.get("tlp") == "amber", link
    else:
        assert link.get("source_refs") == [ref] and not link.get("tlp"), "P1 names one actor: the link opens"
    assert hist.written(hist.build(client, KINDS)) == 0, "the settle's values equal the next build's"


def test_k5_s_settle_visits_the_whole_kind_only_when_the_run_touched_an_otx_input(client, raw_driver, monkeypatch):
    """Two malware with own K5 links; a run that re-tags one OTX actor visits every K5 start node; a run that writes
    only a CVE (no K5 input) visits none, until an OTX ref without a report node exists: the sync passes every missing
    ref to the settle on every run, so the CVE-only run then visits the whole kind too."""
    inputs = Inputs()
    for i in range(2):
        _add(inputs, "otx_mal", FAMILIES[i], "white", {"pid": PIDS[i]})
        _add(inputs, "otx_act", ACTORS[i], "white", {"pid": PIDS[i]})
        inputs.pulses[PIDS[i]] = Pulse(PIDS[i], "white", malware=[FAMILIES[i]], adversary=ACTORS[i])
    actor = next(a for a in inputs.attrs.values() if a.kind == "otx_act")
    cve = _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": PIDS[0]})
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert len(hist.own_links(raw_driver, KINDS)[K5]) == 2
    actor.level = "green"
    ok, nodes = _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[actor.uuid], pulses=[])
    assert ok and nodes == 2, "the whole kind"
    cve.level = "green"
    ok, nodes = _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[cve.uuid], pulses=[])
    assert ok and nodes == 0, "no K5 input: no K5 start node"
    _k5_equals_fresh(client, raw_driver)
    # An OTX indicator citing a pulse without a report node: every run passes that missing ref to the settle as a
    # touched OTX report ref, so even a CVE-only run settles the whole kind (2026-12-19, S2c; RUNBOOK).
    orphan = _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": PIDS[3]})
    assert PIDS[3] not in inputs.pulses
    assert _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[orphan.uuid], pulses=[])[0]
    assert client.read_link_levels().missing.get("alienvault_otx") == [f"alienvault_otx:{PIDS[3]}"]
    cve.level = "white"
    ok, nodes = _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[cve.uuid], pulses=[])
    assert ok and nodes == 2, "a missing OTX ref is a touched OTX input on every run"
    _k5_equals_fresh(client, raw_driver)


# --------------------------------------------------------------------------- #
# A written edge deleted (2026-12-19, S2c): a source: tag edit, a curated claim withdrawn
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("new_kind", ["misp_ind", "tf_ind"], ids=["to MISP", "to ThreatFox"])
@pytest.mark.parametrize("pair", ["pid-less", "with pid"])
def test_a_source_tag_edit_that_empties_an_indicator_s_otx_edge(client, raw_driver, monkeypatch, pair, new_kind):
    """fuzzfam-a -> turla rests on indicator d0's pair (in pulse P1; without a pulse id, or with P4). d0's attribute
    then loses its OTX ``source:`` tag (same uuid, another feed): the strip empties and deletes its OTX edge, so d0
    has no OTX edge left and no pair-table row. The deletion stamps d0 (``sourced_removed_at``), the settle reads it as
    touched and as a K5 OTX input (the deleted edge's feed is not kept), visits the whole kind and removes the link:
    stored equals fresh at that settle."""
    p1, p2, p3, p4 = PIDS
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p2})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p3})
    pa = f"{FAMILIES[0]}::{ACTORS[0]}" + ("" if pair == "pid-less" else f"::{p4}")
    d0 = _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p1, "pa": [pa]})
    for p in PIDS:
        inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    assert len(hist.own_links(raw_driver, KINDS)[K5]) == 1
    d0.kind, d0.meta = new_kind, {}
    ok, nodes = _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[d0.uuid], pulses=[])
    edges = _cypher(
        raw_driver,
        "MATCH (:Indicator {value: $v})-[:SOURCED_FROM]->(s:Source) RETURN collect(s.source_id) AS s",
        v=DOMAINS[0],
    )
    assert "alienvault_otx" not in edges[0]["s"], "the OTX edge is gone"
    assert ok and nodes >= 1
    assert _k5_equals_fresh(client, raw_driver)[K5] == {}, "no record states the pair any more"
    assert hist.written(hist.build(client, KINDS)) == 0, "the settle's values equal the next build's"


def test_a_source_tag_edit_that_moves_an_actor_off_a_several_actor_pulse(client, raw_driver, monkeypatch):
    """Pulse P1 lists fuzzfam-a with adversary turla, and actors turla and kimsuky cite it in their OTX records: it
    names several actors, so the pair fuzzfam-a::turla::P1 gives nothing. Kimsuky's attribute loses its OTX
    ``source:`` tag (a MISP actor now): its OTX edge is deleted and P1 names one actor. The settle reads kimsuky as
    touched by the deletion and as a K5 OTX input, visits the whole kind and opens the link (stored equals fresh)."""
    p1, p2, _p3, p4 = PIDS
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p1})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p1})
    kimsuky = _add(inputs, "otx_act", ACTORS[1], "white", {"pid": p1})
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p2, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p1}"]})
    inputs.pulses[p1] = Pulse(p1, "white", malware=[FAMILIES[0]], adversary=ACTORS[0])
    inputs.pulses[p2] = Pulse(p2, "white")
    inputs.pulses[p4] = Pulse(p4, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    assert hist.own_links(raw_driver, KINDS)[K5] == {}, "P1 names several actors"
    kimsuky.kind, kimsuky.meta = "misp_act", {}
    ok, _nodes = _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[kimsuky.uuid], pulses=[])
    assert ok
    edges = _cypher(
        raw_driver,
        "MATCH (:ThreatActor {name: $v})-[:SOURCED_FROM]->(s:Source) RETURN collect(s.source_id) AS s",
        v=ACTORS[1],
    )
    assert edges[0]["s"] == ["misp"], "the OTX edge is gone"
    (link,) = _k5_equals_fresh(client, raw_driver)[K5].values()
    assert link.get("source_refs") == [f"alienvault_otx:{p1}"] and not link.get("tlp"), "P1 names one actor"
    assert hist.written(hist.build(client, KINDS)) == 0, "the settle's values equal the next build's"


def test_a_withdrawn_curated_claim_is_settled(client, raw_driver, monkeypatch):
    """A curated claim (a fact of the curated source, not tied to a report) attributes fuzzfam-a (a MISP malware) to
    turla. The claim is withdrawn (its attribute now carries none): the curated write strips the fact and deletes the
    facts-only claim edge, and writes no other edge of the malware. The deletion stamps the malware, so the settle
    visits it and removes the attribution (stored equals fresh)."""
    curated = "coreideas"
    _cypher(
        raw_driver,
        f"CREATE (:Source:{LABEL} {{source_id: $s, uuid: $u}})",
        s=curated,
        u=compute_node_uuid("Source", {"source_id": curated}),
    )
    inputs = Inputs()
    _add(inputs, "misp_mal", FAMILIES[0], "white", {})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": PIDS[2]})
    inputs.pulses[PIDS[2]] = Pulse(PIDS[2], "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    key = "99999999-9999-4999-8999-000000000001"
    fact = {
        "a": key,
        "t": "ATTRIBUTED_TO",
        "to": "ThreatActor",
        "k": ACTORS[0],
        "q": "C",
        "f": curated,
        "r": [],
        "l": "white",
        "e": "501",
        "m": "curated",
        "c": 0.9,
        "ci": [],
    }

    def claim(facts: List[Dict[str, Any]]) -> bool:
        sync = _sync(client)
        out = client.merge_curated_claim_facts(
            [{"a": key, "subject": ["Malware", "name", FAMILIES[0]], "facts": facts}]
        )
        _label_all(raw_driver)
        assert out["attributes_written"] == 1, out
        ok, _results = _settle(sync, client, monkeypatch, None, KINDS)
        return ok

    assert claim([fact])
    (link,) = _k5_equals_fresh(client, raw_driver)[K5].values()
    assert link.get("sources") == [curated]
    assert claim([])
    edges = _cypher(
        raw_driver,
        "MATCH (:Malware {name: $v})-[:SOURCED_FROM]->(s:Source) RETURN collect(s.source_id) AS s",
        v=FAMILIES[0],
    )
    assert edges[0]["s"] == ["misp"], "the claim edge is gone"
    assert _k5_equals_fresh(client, raw_driver)[K5] == {}, "the withdrawn claim's attribution goes at the settle"
    assert hist.written(hist.build(client, KINDS)) == 0


# --------------------------------------------------------------------------- #
# A corrupt entry (2026-12-19, S2c, owner decision): its edge's refs read red; its OTX pulses may name several actors
# --------------------------------------------------------------------------- #


def _corrupt(raw_driver, value: str) -> None:
    _cypher(
        raw_driver,
        "MATCH (:Indicator {value: $v})-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
        "SET sf.record_tlps = ['{not json']",
        v=value,
    )


@pytest.mark.parametrize("record_level", ["red", "amber+strict", "amber", "green"])
@pytest.mark.parametrize("report_level", ["white", "green"])
def test_a_corrupt_entry_reads_its_refs_red(client, raw_driver, monkeypatch, record_level, report_level):
    """Indicator d0's OTX record (hand-tagged *record_level*) in pulse P (*report_level*) raises the d0 -> CVE link of
    P's report join; the entry is then corrupted. Its refs read red (the skipped entry's level is unknown), so the
    next build gives the link the red closed form whatever the lost level was (B1b: the amber entry of a green
    report), and checks 18a and 18e pass on it."""
    p = PIDS[0]
    inputs = Inputs()
    _add(inputs, "otx_ind", DOMAINS[0], record_level, {"pulse_id": p})
    _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p})
    inputs.pulses[p] = Pulse(p, report_level, indicators=[DOMAINS[0]], cves=[CVES[0]])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    _corrupt(raw_driver, DOMAINS[0])
    levels = client.read_link_levels()
    ref = f"alienvault_otx:{p}"
    assert levels.forced == (ref,) and levels.as_param()[ref] == "red"
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = hist.own_links(raw_driver, KINDS)[K7].values()
    assert link.get("tlp") == "red" and not link.get("source_refs"), link
    assert link.get("restricted_refs") == [f"red|{ref}"], link
    assert hist.snap2(hist.own_links(raw_driver, KINDS), hist.fresh_links(client, KINDS), KINDS) == []
    vfb = _vfb()

    def post(statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, params or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    checks = {c["check"]: c for c in rep.checks}
    for name in ("restricted_lists_well_formed", "links_match_their_records"):
        assert checks[name]["ok"] is not False, copy.deepcopy(checks[name])


@pytest.mark.parametrize("corrupt", [True, False], ids=["a corrupt entry on d1", "control"])
def test_a_forced_ref_never_explains_another_record_s_level_away(client, raw_driver, monkeypatch, corrupt):
    """Indicator d0's one OTX record is red and carries pulses P1 and P2, both white; P1's report links d0 and cve0
    (K7). The record is stricter than every report ref it carries, so it raises P1's ref to red (0.5.3, O-C10) and the
    link is red. Indicator d1's OTX edge carries P2 only; a corrupt entry is then added beside its valid record, which
    forces P2 red graph-wide (D3). P2's forced red is not P2's report level, so it does not explain d0's red record
    away: P1 stays red, stored equals fresh, a second build writes 0 and the compiler's own check finds no defect.
    Before (2026-12-19, S2c), the raise read P2 at its forced red, so P1 fell to white and the link opened."""
    p1, p2 = PIDS[0], PIDS[1]
    inputs = Inputs()
    _add(inputs, "otx_ind", DOMAINS[0], "red", {"pulse_id": p1, "report_ids": [p1, p2]})
    _add(inputs, "otx_ind", DOMAINS[1], "white", {"pulse_id": p2})
    _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p1})
    inputs.pulses[p1] = Pulse(p1, "white", indicators=[DOMAINS[0]], cves=[CVES[0]])
    inputs.pulses[p2] = Pulse(p2, "white", indicators=[DOMAINS[1]])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    ref1, ref2 = f"alienvault_otx:{p1}", f"alienvault_otx:{p2}"
    (before,) = hist.own_links(raw_driver, KINDS)[K7].values()
    assert before.get("tlp") == "red" and before.get("restricted_refs") == [f"red|{ref1}"], before
    if corrupt:
        _cypher(
            raw_driver,
            "MATCH (:Indicator {value: $v})-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
            "SET sf.record_tlps = sf.record_tlps + ['{not json']",
            v=DOMAINS[1],
        )
    levels = client.read_link_levels()
    assert levels.forced == ((ref2,) if corrupt else ())
    assert levels.unforced_param() == ({ref2: ""} if corrupt else {}), "P2's node is white"
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = hist.own_links(raw_driver, KINDS)[K7].values()
    assert link.get("tlp") == "red" and not link.get("source_refs"), link
    assert link.get("restricted_refs") == [f"red|{ref1}"], link
    assert hist.differing(hist.own_links(raw_driver, [K7]), hist.fresh_links(client, [K7])) == {}
    assert hist.written(hist.build(client, KINDS)) == 0
    check = lc.check_kind(client, K7, {"link_levels": client.read_link_levels()})
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


@pytest.mark.parametrize("beside", [False, True], ids=["alone", "beside another pulse"])
def test_a_corrupt_entry_s_pulses_may_name_several_actors(client, raw_driver, monkeypatch, beside):
    """Pulse P names turla alone, and the only several-actor evidence for it is indicator d1's ``sap`` mark; that
    entry is corrupted. P may name several actors, so it gives no attribution of its own: fuzzfam-a -> turla stays away
    (it would open on a skipped mark). *beside*: P2 gives the attribution too, which then keeps P, red (2026-12-21).
    Check 13b judges by the marks the readable records hold: none, so it passes on the link that names P."""
    p, p2 = PIDS[:2]
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p})
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p}"]})
    _add(inputs, "otx_ind", DOMAINS[1], "white", {"pulse_id": p, "sap": [p]})
    inputs.pulses[p] = Pulse(p, "white", indicators=[DOMAINS[1]], malware=[FAMILIES[0]], adversary=ACTORS[0])
    ref, ref2 = f"alienvault_otx:{p}", f"alienvault_otx:{p2}"
    if beside:
        _add(inputs, "otx_ind", DOMAINS[2], "white", {"pulse_id": p2, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p2}"]})
        inputs.pulses[p2] = Pulse(p2, "white")

    def link() -> Any:
        links = list(_k5_equals_fresh(client, raw_driver)[K5].values())
        return [(x.get("tlp"), x["source_refs"], x.get("restricted_refs")) for x in links]

    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    assert link() == ([(None, [ref2], None)] if beside else []), "P is marked several-actor"
    _corrupt(raw_driver, DOMAINS[1])
    import link_kinds

    values = link_kinds.read_k5_params(client)
    assert (values["k5_several_refs"], values["k5_doubtful_refs"]) == ([], [ref])
    assert all(r.ok for r in hist.build(client, KINDS))
    assert link() == ([("red", [ref2], [f"red|{ref}"])] if beside else []), "no attribution opens on the skipped mark"
    vfb = _vfb()

    def post(statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, params or {})]

    monkeypatch.setattr(vfb, "_post", post)
    marked = vfb._marked_records()
    assert (marked["pulses"], marked["indicators"], marked["doubtful"]) == ([], 0, [p])
    checks = {c["check"]: c for c in vfb.run_checks(False, False).checks}
    check = checks["attribution_from_single_actor_reports"]
    assert check["ok"] is (True if beside else None) and check["detail"]["links"] == int(beside), copy.deepcopy(check)


def _corrupt_node_edge(raw_driver, label: str, name: str, entries: List[str]) -> None:
    _cypher(
        raw_driver,
        f"MATCH (:{label} {{name: $v}})-[sf:SOURCED_FROM]->(:Source {{source_id: 'alienvault_otx'}}) "
        "SET sf.record_tlps = $x",
        v=name,
        x=entries,
    )


@pytest.mark.parametrize("where", ["Malware", "ThreatActor"])
@pytest.mark.parametrize("level", ["red", "amber", "white"])
def test_a_corrupt_entry_on_a_node_s_own_record_closes_a_pair_without_a_pulse_id(
    client, raw_driver, monkeypatch, where, level
):
    """2026-12-19 (S2c): a pair without a pulse id (indicator d0's ``fuzzfam-a::turla`` in white pulse P1) reads the
    malware's and the actor's own OTX records; the one on *where*'s edge is hand-tagged *level*, so the link is at
    *level* (open at white). That record is then corrupted. The skipped entry reads as a closed red record, so after a
    build the link is red (the closed form: no source, ``red|alienvault_otx``), never open; stored equals fresh, check
    18e passes and a second build writes nothing (a red or amber pair used to open here)."""
    p1, p2, p3, _p4 = PIDS
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], level if where == "Malware" else "white", {"pid": p2})
    _add(inputs, "otx_act", ACTORS[0], level if where == "ThreatActor" else "white", {"pid": p3})
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p1, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}"]})
    for p in (p1, p2, p3):
        inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (before,) = _k5_equals_fresh(client, raw_driver)[K5].values()
    assert before.get("tlp") == (None if level == "white" else level), before
    _corrupt_node_edge(raw_driver, where, FAMILIES[0] if where == "Malware" else ACTORS[0], ["{not json"])
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = _k5_equals_fresh(client, raw_driver)[K5].values()
    assert link.get("tlp") == "red" and not link.get("sources") and not link.get("source_refs"), link
    assert link.get("restricted_refs") == ["red|alienvault_otx"], link
    assert hist.written(hist.build(client, KINDS)) == 0
    vfb = _vfb()

    def post(statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, params or {})]

    monkeypatch.setattr(vfb, "_post", post)
    rep = vfb.Report()
    vfb._link_level_checks(rep)
    checks = {c["check"]: c for c in rep.checks}
    assert checks["links_match_their_records"]["ok"] is not False, copy.deepcopy(checks["links_match_their_records"])


def test_a_corrupt_entry_on_a_node_s_own_record_leaves_a_pair_with_a_pulse_id(client, raw_driver, monkeypatch):
    """The control: a pair with a pulse id reads the carrying record and its pulse's level only, not the nodes' own
    records, so a corrupt entry on the malware's OTX edge (which cites another pulse) leaves it open."""
    p1, p2, p3, _p4 = PIDS
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "red", {"pid": p2})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p3})
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p1, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p1}"]})
    for p in (p1, p2, p3):
        inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    _corrupt_node_edge(raw_driver, "Malware", FAMILIES[0], ["{not json"])
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = _k5_equals_fresh(client, raw_driver)[K5].values()
    assert not link.get("tlp") and link.get("source_refs") == [f"alienvault_otx:{p1}"], link


# --------------------------------------------------------------------------- #
# A record's x (2026-12-20, owner decision): an x that is present and not false reads as closed
# --------------------------------------------------------------------------- #

_NO_X = object()  # the entry as the sync writes it: no x
X_CASES = [(_NO_X, False), (False, False), (True, True), ("true", True), (1, True), ("false", True), (None, True)]
X_IDS = ["absent", "false", "true", "text true", "1", "text false", "null"]


def _with_x(raw_driver, label: str, key: str, value: str, x: Any) -> str:
    """The one OTX entry of the node, with *x* written into it (as ``encode`` writes it: still of the entry form)."""
    import link_records

    (entry,) = _entries(raw_driver, label, key, value, "alienvault_otx")
    if x is _NO_X:
        return entry
    text = link_records.encode({**json.loads(entry), "x": x})
    assert link_records.has_entry_form(text, link_records.RECORD_TLPS)
    _set_entries(raw_driver, label, key, value, "alienvault_otx", [text])
    return text


def _x_read(client, raw_driver, monkeypatch, kind: link_tlp.Kind, ref: str, x: Any, closed: bool) -> None:
    """After a build: the one link of *kind* is closed (amber: a closed record raises its ref to at least amber,
    0.5.3) or open (*ref* in ``source_refs``); stored equals fresh and 18e finds no defect; 18f reports an ``x`` that
    is not ``true`` (``bad_x``) and counts the closed entry."""
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = hist.own_links(raw_driver, KINDS)[kind].values()
    if closed:
        assert link.get("tlp") == "amber" and not link.get("source_refs"), link
        assert link.get("restricted_refs") == [f"amber|{ref}"], link
    else:
        assert not link.get("tlp") and link.get("source_refs") == [ref], link
    assert hist.differing(hist.own_links(raw_driver, [kind]), hist.fresh_links(client, [kind])) == {}
    check = lc.check_kind(client, kind, {"link_levels": client.read_link_levels()})
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check
    vfb = _vfb()
    monkeypatch.setattr(vfb, "_post", _post_on(raw_driver))
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    (check18f,) = rep.checks
    assert check18f["detail"].get("bad_x", 0) == (0 if x is _NO_X or x is True else 1), copy.deepcopy(check18f)
    assert check18f["detail"].get("closed_entries") == int(closed), copy.deepcopy(check18f)


@pytest.mark.parametrize("x, closed", X_CASES, ids=X_IDS)
def test_a_record_s_x_present_and_not_false_reads_closed_in_a_report_join(client, raw_driver, monkeypatch, x, closed):
    """Indicator d0's white OTX record in white pulse P, which names cve0 (a K7 report join), gets an ``x``. Any
    ``x`` that is present and not the boolean ``false`` reads as closed (owner decision 2026-12-20), so it raises
    P's ref to amber: ``true`` as a guard writes it, and ``"true"``, ``1``, ``"false"`` as text and ``null`` alike.
    An absent ``x`` and ``"x":false`` leave the link open. Before, only ``true`` read as closed, so the other values
    opened the link."""
    p = PIDS[0]
    inputs = Inputs()
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p})
    _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p})
    inputs.pulses[p] = Pulse(p, "white", indicators=[DOMAINS[0]], cves=[CVES[0]])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    _with_x(raw_driver, "Indicator", "value", DOMAINS[0], x)
    _x_read(client, raw_driver, monkeypatch, K7, f"alienvault_otx:{p}", x, closed)


@pytest.mark.parametrize("x, closed", X_CASES, ids=X_IDS)
def test_a_record_s_x_present_and_not_false_reads_closed_in_the_pair_table(client, raw_driver, monkeypatch, x, closed):
    """Indicator d0's white OTX record states the pair fuzzfam-a::turla in white pulse P1 (K5's pair table, a pair
    with a pulse id) and gets an ``x``: the carrying record is closed by the same rule as in a report join, so the
    attribution is amber, or open when ``x`` is absent or ``false``."""
    p1, p2, p3, _p4 = PIDS
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p2})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p3})
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p1, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p1}"]})
    for p in (p1, p2, p3):
        inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    _with_x(raw_driver, "Indicator", "value", DOMAINS[0], x)
    _x_read(client, raw_driver, monkeypatch, K5, f"alienvault_otx:{p1}", x, closed)


# --------------------------------------------------------------------------- #
# A tag names its malware or actor in any case (2026-12-21)
# --------------------------------------------------------------------------- #

TAG_FORMS = {
    "malware": (K6, 'misp-galaxy:malware="FuzzFam-A"'),
    "malware with its ATT&CK id": (K6, 'misp-galaxy:mitre-malware="FuzzFam-A - S9999"'),
    "malware-type": (K6, "malware-type:FUZZFAM-A"),
    "threat-actor": (K5, "threat-actor:Turla"),
    "actor galaxy": (K5, 'misp-galaxy:threat-actor="TURLA"'),
}


@pytest.mark.parametrize("form", sorted(TAG_FORMS))
def test_a_tag_links_the_node_it_names_in_any_case(client, raw_driver, monkeypatch, form):
    """Indicator d0 (K6) or malware fuzzfam-a (K5) carries a tag that names its end with capital letters; the node's
    name is in lower case. The end does not exist yet, so there is no link. A later run writes the end from a feed
    other than OTX (which would settle the whole kind): its settle finds the start through the fact and writes the
    link. A build then writes nothing, stored equals fresh and 18e finds no defect."""
    kind, tag = TAG_FORMS[form]
    inputs = Inputs()
    start, end = (
        (("misp_ind", DOMAINS[0]), ("misp_mal", "FuzzFam-A"))
        if kind == K6
        else (
            ("misp_mal", FAMILIES[0]),
            ("misp_act", "Turla"),
        )
    )
    _add(inputs, *start, "white", {}, [tag])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert hist.own_links(raw_driver, KINDS)[kind] == {}, "the end is not in the graph"
    named = _add(inputs, *end, "white", {})
    assert _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[named.uuid])[0]
    ((pair, link),) = hist.own_links(raw_driver, KINDS)[kind].items()
    keys = [_node_uuid(raw_driver, kind[1], _KEYS[kind[1]], start[1])]
    keys.append(_node_uuid(raw_driver, kind[2], "name", end[1].lower()))
    assert list(pair) == keys and link["match_type"] == "misp_attribute_tag" and not link.get("tlp"), link
    assert hist.written(hist.build(client, KINDS)) == 0
    assert hist.differing(hist.own_links(raw_driver, KINDS), hist.fresh_links(client, KINDS)) == {}
    check = lc.check_kind(client, kind, {"link_levels": client.read_link_levels()})
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


# --------------------------------------------------------------------------- #
# A corrupt entry on a feed that is not a report feed (2026-12-20, owner decision): the families its edge's other
# records name stay red
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("how", ["not json", "repeated level"])
@pytest.mark.parametrize("sibling", ["amber", "white"])
def test_a_corrupt_threatfox_entry_keeps_its_edge_s_family_red(client, raw_driver, monkeypatch, how, sibling):
    """Indicator d1 has two ThreatFox records naming FUZZFAM-B (a *sibling* one and a red one; no ThreatFox id, so
    g9 keys both by the feed), and the OTX malware fuzzfam-b is present: the K6 link is red (amber sibling) or open
    (white sibling). The red entry is then replaced by one not of the entry form (*how*: ``{not json``, or the red
    entry with ``"l":"white"`` appended, which APOC would read white). ThreatFox is no report feed, so D3 forces
    none of its refs; the skipped entry asserts a red F ``threatfox`` for FUZZFAM-B, the family the edge's other record
    names (owner decision 2026-12-20), so the link stays red. Before, it fell to amber. A white sibling still opens
    the key (0.4.2.3, unchanged). Stored equals fresh, a second build writes nothing and 18e finds no defect."""
    p = PIDS[0]
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[1], "white", {"pid": p})
    _add(inputs, "tf_ind", DOMAINS[1], sibling, {"malware_family": FAMILIES[1].upper()})
    _add(inputs, "tf_ind", DOMAINS[1], "red", {"malware_family": FAMILIES[1].upper()})
    inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (before,) = hist.own_links(raw_driver, KINDS)[K6].values()
    assert before.get("tlp") == ("red" if sibling == "amber" else None), before
    entries = _entries(raw_driver, "Indicator", "value", DOMAINS[1], "threatfox")
    (red,) = [x for x in entries if '"l":"red"' in x]
    bad = "{not json" if how == "not json" else _not_of_the_form(red, "repeated level")
    _set_entries(raw_driver, "Indicator", "value", DOMAINS[1], "threatfox", [x for x in entries if x != red] + [bad])
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = hist.own_links(raw_driver, KINDS)[K6].values()
    if sibling == "amber":
        assert link.get("tlp") == "red" and not link.get("sources"), link
        assert link.get("restricted_refs") == ["red|threatfox"], link
    else:
        assert not link.get("tlp") and link.get("sources") == ["threatfox"], link
        assert not link.get("restricted_refs") and link.get("attribute_tlp") == "white", link
    assert hist.differing(hist.own_links(raw_driver, [K6]), hist.fresh_links(client, [K6])) == {}
    assert hist.written(hist.build(client, KINDS)) == 0
    check = lc.check_kind(client, K6, {"link_levels": client.read_link_levels()})
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


# --------------------------------------------------------------------------- #
# A corrupt entry on an OTX edge (2026-12-20, owner decision): the keys without a ref its edge's other records state
# (a family without a pulse ref, a pair without a pulse id) stay red
# --------------------------------------------------------------------------- #


def _corrupt_the_red_entry(raw_driver, value: str, how: str) -> None:
    """Indicator *value*'s red OTX entry replaced by one not of the entry form (*how*: ``{not json``, or the entry with
    ``"l":"white"`` appended, which APOC would read white)."""
    entries = _entries(raw_driver, "Indicator", "value", value, "alienvault_otx")
    (red,) = [x for x in entries if '"l":"red"' in x]
    bad = "{not json" if how == "not json" else _not_of_the_form(red, "repeated level")
    _set_entries(raw_driver, "Indicator", "value", value, "alienvault_otx", [x for x in entries if x != red] + [bad])


def _open_or_red(link: Dict[str, Any], sibling: str) -> None:
    """The link's one key ``alienvault_otx`` (no ref): red when the kept record is amber, open when it is white."""
    if sibling == "amber":
        assert link.get("tlp") == "red" and not link.get("sources"), link
        assert link.get("restricted_refs") == ["red|alienvault_otx"], link
    else:
        assert not link.get("tlp") and link.get("sources") == ["alienvault_otx"], link
        assert not link.get("restricted_refs") and link.get("attribute_tlp") == "white", link


@pytest.mark.parametrize("how", ["not json", "repeated level"])
@pytest.mark.parametrize("sibling", ["amber", "white"])
@pytest.mark.parametrize("gen", ["g9", "g9b"])
def test_a_corrupt_otx_entry_keeps_a_family_without_a_pulse_ref_red(client, raw_driver, monkeypatch, gen, sibling, how):
    """Indicator d1 has two OTX records without a pulse id (so no pulse ref) naming fuzzfam-b (*gen*: g9 reads the
    family of ``OTX_META.malware_family``, g9b the pulse families of ``OTX_META.mf``), a *sibling* one and a red one:
    each asserts F ``alienvault_otx``, a key without a ref, so the K6 link to fuzzfam-b is red (amber sibling) or open
    (white sibling). The red entry is then replaced by one not of the entry form (*how*). OTX is a report feed, but D3
    forces only the edge's refs, and these records carry none: the skipped entry adds one red F ``alienvault_otx`` for
    the family the sibling names (owner decision 2026-12-20), so the link stays red; before, it fell to amber. A white
    sibling still opens the key (0.4.2.3). Stored equals fresh, a second build writes nothing and 18e finds no defect."""
    p = PIDS[0]
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[1], "white", {"pid": p})
    family: Dict[str, Any] = {"malware_family": FAMILIES[1]} if gen == "g9" else {"mf": [FAMILIES[1]]}
    _add(inputs, "otx_ind", DOMAINS[1], sibling, dict(family))
    _add(inputs, "otx_ind", DOMAINS[1], "red", dict(family))
    inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (before,) = hist.own_links(raw_driver, KINDS)[K6].values()
    assert before.get("tlp") == ("red" if sibling == "amber" else None), before
    assert before.get("confidence_score") == (0.8 if gen == "g9" else 0.6), before
    _corrupt_the_red_entry(raw_driver, DOMAINS[1], how)
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = hist.own_links(raw_driver, KINDS)[K6].values()
    _open_or_red(link, sibling)
    assert hist.differing(hist.own_links(raw_driver, [K6]), hist.fresh_links(client, [K6])) == {}
    assert hist.written(hist.build(client, KINDS)) == 0
    check = lc.check_kind(client, K6, {"link_levels": client.read_link_levels()})
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


@pytest.mark.parametrize("how", ["not json", "repeated level"])
@pytest.mark.parametrize("sibling", ["amber", "white"])
def test_a_corrupt_otx_entry_keeps_a_pair_without_a_pulse_id_red(client, raw_driver, monkeypatch, sibling, how):
    """Indicator d0 has two OTX records without a pulse id stating the pair fuzzfam-a::turla (no pulse id either), a
    *sibling* one and a red one; the malware's and the actor's own OTX records are white and cite other pulses. Each
    row of the pair table asserts F ``alienvault_otx``, a key without a ref, so the attribution is red (amber sibling)
    or open (white sibling). The red entry is then replaced by one not of the entry form (*how*). The pair table gives
    one more row for the pair the sibling states, red and closed (owner decision 2026-12-20), so the attribution stays
    red; before, it fell to amber. A white sibling still opens it (0.4.2.3). Stored equals fresh, a second build
    writes nothing and 18e finds no defect."""
    _p1, p2, p3, _p4 = PIDS
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p2})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p3})
    pair = {"pa": [f"{FAMILIES[0]}::{ACTORS[0]}"]}
    _add(inputs, "otx_ind", DOMAINS[0], sibling, dict(pair))
    _add(inputs, "otx_ind", DOMAINS[0], "red", dict(pair))
    for p in (p2, p3):
        inputs.pulses[p] = Pulse(p, "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (before,) = _k5_equals_fresh(client, raw_driver)[K5].values()
    assert before.get("tlp") == ("red" if sibling == "amber" else None), before
    _corrupt_the_red_entry(raw_driver, DOMAINS[0], how)
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = _k5_equals_fresh(client, raw_driver)[K5].values()
    _open_or_red(link, sibling)
    assert hist.written(hist.build(client, KINDS)) == 0
    check = lc.check_kind(client, K5, {"link_levels": client.read_link_levels()})
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


@pytest.mark.parametrize("report", ["white", None], ids=["a white report", "no report node"])
def test_a_corrupt_otx_entry_keeps_a_pair_of_a_pulse_the_writer_cut_red(client, raw_driver, monkeypatch, report):
    """From the MISP writer to the link: an indicator of 130 pulses, whose pair fuzzfam-a::turla names the last one. The
    writer cuts that pulse from the attribute's ids to fit the comment and keeps the pair, so no record cites it and its
    ref is not among the edge's refs. A white and a red record state the pair: the attribution is red. The red entry is
    then replaced by one not of the entry form: D3 does not force the pulse's ref, the repeated red statement of the pair
    does, so the attribution stays red (2026-12-21); before, it took the white record's level."""
    pids = [f"{i:024x}" for i in range(0x100, 0x100 + 130)]
    writer = MISPWriter(url="http://127.0.0.1:9", api_key="dummy", verify_ssl=False)
    attribute = writer.create_attribute(
        {
            "indicator_type": "domain",
            "value": DOMAINS[0],
            "zone": ["global"],
            "tag": "alienvault_otx",
            "pulse_id": pids[0],
            "report_ids": pids[1:],
            "pulse_tlp": "white",
            "pulse_malware_actor_pairs": [f"{FAMILIES[0]}::{ACTORS[0]}::{pids[-1]}"],
            "confidence_score": 0.5,
        }
    )
    meta = json.loads(attribute["comment"][len("OTX_META:") :])
    assert pids[-1] not in [meta["pulse_id"], *meta["report_ids"]] and pids[-1] in meta["pa"][0], "the pulse is cut"
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": pids[0]})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": pids[0]})
    _add(inputs, "otx_ind", DOMAINS[0], "white", meta)
    _add(inputs, "otx_ind", DOMAINS[0], "red", meta)
    inputs.pulses[pids[0]] = Pulse(pids[0], "white")
    if report:
        inputs.pulses[pids[-1]] = Pulse(pids[-1], report)
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    ref = f"alienvault_otx:{pids[-1]}"
    cited = _cypher(raw_driver, "MATCH (:Indicator)-[r:SOURCED_FROM]->(:Source) RETURN r.source_refs AS refs")
    assert len(cited) == 1 and ref not in cited[0]["refs"]
    for corrupt in (False, True):
        if corrupt:
            _corrupt_the_red_entry(raw_driver, DOMAINS[0], "repeated level")
            assert ref not in client.read_link_levels().forced
        assert all(r.ok for r in hist.build(client, KINDS))
        (link,) = _k5_equals_fresh(client, raw_driver)[K5].values()
        assert (link.get("tlp"), link.get("source_refs"), link.get("restricted_refs")) == ("red", [], [f"red|{ref}"])
    check = lc.check_kind(client, K5, {"link_levels": client.read_link_levels()})
    assert all(check[d] == 0 for d in lc.LINK_CHECK_DEFECTS), check


# --------------------------------------------------------------------------- #
# One rule of a corrupt entry (2026-12-19, S2c): not of the entry form, in every reader and every pass
# --------------------------------------------------------------------------- #


def _entries(raw_driver, label: str, key: str, value: str, feed: str) -> List[str]:
    (row,) = _cypher(
        raw_driver,
        f"MATCH (n:{label} {{{key}: $v}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) RETURN sf.record_tlps AS x",
        v=value,
        f=feed,
    )
    return list(row["x"] or [])


def _set_entries(raw_driver, label: str, key: str, value: str, feed: str, entries: List[str]) -> None:
    _cypher(
        raw_driver,
        f"MATCH (n:{label} {{{key}: $v}})-[sf:SOURCED_FROM]->(:Source {{source_id: $f}}) SET sf.record_tlps = $x",
        v=value,
        f=feed,
        x=entries,
    )


def _post_on(raw_driver):
    def post(statement: str, params: Optional[Dict[str, Any]] = None, timeout: int = 180) -> List[Dict[str, Any]]:
        with raw_driver.session(default_access_mode="READ") as session:
            return [dict(r) for r in session.run(statement, params or {})]

    return post


def _malformed_counted(kind: Optional[link_tlp.Kind] = None) -> float:
    """The skipped entries counted for *kind*, or (None) for the levels map."""
    import metrics_server

    labels = {"read": kind[0], "kind": link_tlp.kind_label(kind)} if kind else {"read": "levels map", "kind": ""}
    return metrics_server.REGISTRY.get_sample_value("edgeguard_link_entries_malformed_total", labels) or 0.0


def _not_of_the_form(entry: str, how: str) -> str:
    """*entry* (a well-formed record entry) made into one APOC parses but the entry form leaves out (*how*), or one
    APOC fails on (a 22-digit number, a fraction of 1,100 digits, a key of 25,001 emoji: 50,002 UTF-16 units in an
    entry of about 25,000 characters). 2026-12-21: the ``TYPED`` ones parse and hold a value of another type than the
    writers give its key, which a statement that read it failed on."""
    import link_records

    rec = json.loads(entry)
    if how in TYPED:
        out = link_records.encode({**rec, **TYPED[how]})
        assert not link_records.has_entry_form(out, link_records.RECORD_TLPS)
        return out
    out = {
        "joined objects": link_records.encode({k: v for k, v in rec.items() if k != "sa"}) + entry,
        "nested object": '{"zz":{"q":1},' + entry[1:],
        "22-digit number": '{"zz":1234567890123456789012,' + entry[1:],
        "repeated level": entry[:-1] + ',"l":"white"}',
        "repeated mark": entry[:-1] + ',"sa":[]}',
        "1,100-digit fraction": '{"zz":0.' + "1" * 1100 + "," + entry[1:],
        "25,001-emoji key": '{"' + "\U0001f600" * 25_001 + '":1,' + entry[1:],
    }[how]
    assert not link_records.has_entry_form(out, link_records.RECORD_TLPS)
    return out


# 2026-12-21 (owner decision): values of another type than their key's in a record entry.
TYPED: Dict[str, Dict[str, Any]] = {
    "a list as the event": {"e": ["5"]},
    "a list as the level": {"l": ["red"]},
    "a number among the refs": {"r": ["alienvault_otx:zz", 7]},
    "a number among the zones": {"z": ["energy", 7]},
    "true among the stated refs": {"sr": [True, "energy|x"]},
    "a list as the family": {"mf": ["fuzzfam-a"]},
    "a number among the pulse families": {"pf": ["fuzzfam-a", 7]},
}


@pytest.mark.parametrize("how", ["joined objects", "repeated mark"])
def test_a_joined_entry_hiding_a_mark_keeps_the_attribution_closed_and_13b_agrees(client, raw_driver, monkeypatch, how):
    """Pulse P names turla alone; the only several-actor evidence is indicator d1's ``sa`` mark. d1's entry is replaced
    by one that hides the mark from APOC (*how*): a well-formed object without the mark joined to the original (APOC
    parses the first object), or the original with ``"sa":[]`` appended (APOC keeps a repeated key's last value). The
    text is not of the entry form, so every reader takes it as corrupt: the edge's pulses may name several actors (the
    marks read's ``doubtful``, no mark), the attribution fuzzfam-a -> turla stays away, 18f flags the entry and the
    compiler's counters count it."""
    p = PIDS[0]
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": p})
    _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p})
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}::{p}"]})
    _add(inputs, "otx_ind", DOMAINS[1], "white", {"pulse_id": p, "sap": [p]})
    inputs.pulses[p] = Pulse(p, "white", indicators=[DOMAINS[1]], malware=[FAMILIES[0]], adversary=ACTORS[0])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    assert hist.own_links(raw_driver, KINDS)[K5] == {}, "P is marked several-actor"
    (entry,) = _entries(raw_driver, "Indicator", "value", DOMAINS[1], "alienvault_otx")
    assert '"sa"' in entry
    _set_entries(raw_driver, "Indicator", "value", DOMAINS[1], "alienvault_otx", [_not_of_the_form(entry, how)])
    import link_kinds

    k5_before, map_before = _malformed_counted(K5), _malformed_counted()
    values = link_kinds.read_k5_params(client)
    assert (values["k5_several_refs"], values["k5_doubtful_refs"]) == ([], [f"alienvault_otx:{p}"])
    assert _malformed_counted(K5) - k5_before == 2, "the marks read and the pair table each skipped it"
    assert all(r.ok for r in hist.build(client, KINDS))
    assert _malformed_counted() > map_before
    assert hist.own_links(raw_driver, KINDS)[K5] == {}, "no attribution opens on the hidden mark"
    assert hist.differing(hist.own_links(raw_driver, [K5]), hist.fresh_links(client, [K5])) == {}
    vfb = _vfb()
    monkeypatch.setattr(vfb, "_post", _post_on(raw_driver))
    assert (vfb._marked_records()["pulses"], vfb._marked_records()["doubtful"]) == ([], [p])
    rep = vfb.run_checks(False, False)
    checks = {c["check"]: c for c in rep.checks}
    check = checks["attribution_from_single_actor_reports"]
    assert check["ok"] is None and check["detail"]["pulses_marked_on_indicators"] == 0, copy.deepcopy(check)
    inputs_check = checks["link_inputs_well_formed"]
    assert inputs_check["ok"] is False and inputs_check["detail"]["not_entry_form"] == 1, copy.deepcopy(inputs_check)


@pytest.mark.parametrize(
    "how",
    [
        "nested object",
        "22-digit number",
        "joined objects",
        "repeated level",
        "1,100-digit fraction",
        "25,001-emoji key",
        "a list as the event",
        "a number among the refs",
    ],
)
def test_an_entry_not_of_the_form_reads_the_same_whatever_the_batch_holds(client, raw_driver, monkeypatch, how):
    """Indicator d0's OTX record names pulse family fuzzfam-a (``pf``; K6's g9b: the pulse it cites has no report node,
    so the record alone states the pair), indicator d1's ThreatFox record names fuzzfam-b (``mf``; g9). d0's entry is
    replaced by one not of the entry form (*how*: APOC parses the first and the third, fails on the second), and d1's by
    text APOC cannot parse (by hand: no run visits d1). A run then touches d0 alone (a MISP record of its value): the
    settle visits d0 without d1. A build visits both in one batch. The entry is corrupt in both passes, so d0's links as
    the settle stored them equal fresh, the build leaves them as they are (it settles only d1's hand edit), and a second
    build writes nothing (before, the settle parsed a nested object the build's batch skipped next to d1's entry)."""
    inputs = Inputs()
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": PIDS[1]})
    _add(inputs, "otx_mal", FAMILIES[1], "white", {"pid": PIDS[1]})
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": PIDS[0], "mf": [FAMILIES[0]]})
    _add(inputs, "tf_ind", DOMAINS[1], "white", {"malware_family": FAMILIES[1].upper()})
    inputs.pulses[PIDS[1]] = Pulse(PIDS[1], "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    assert len(hist.own_links(raw_driver, KINDS)[K6]) == 2, "d0 -> fuzzfam-a and d1 -> fuzzfam-b"
    (entry,) = _entries(raw_driver, "Indicator", "value", DOMAINS[0], "alienvault_otx")
    _set_entries(raw_driver, "Indicator", "value", DOMAINS[0], "alienvault_otx", [_not_of_the_form(entry, how)])
    _set_entries(raw_driver, "Indicator", "value", DOMAINS[1], "threatfox", ["{not json"])
    touch = _add(inputs, "misp_ind", DOMAINS[0], "white", {})
    assert _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[touch.uuid], pulses=[])[0]
    d0 = _node_uuid(raw_driver, "Indicator", "value", DOMAINS[0])

    def of_d0(links: hist.Links) -> hist.Links:
        return {K6: {pair: p for pair, p in links[K6].items() if pair[0] == d0}}

    settled = of_d0(hist.own_links(raw_driver, [K6]))
    fresh = of_d0(hist.fresh_links(client, [K6]))
    assert hist.differing(settled, fresh) == {}, "the settle (d0 alone) and fresh (every node) read the entry alike"
    assert all(r.ok for r in hist.build(client, KINDS))
    assert of_d0(hist.own_links(raw_driver, [K6])) == settled, "a build, d0 beside d1's unparseable entry, agrees"
    assert hist.differing(hist.own_links(raw_driver, [K6]), hist.fresh_links(client, [K6])) == {}
    assert hist.written(hist.build(client, KINDS)) == 0


@pytest.mark.parametrize("how", ["25,001-emoji key", *TYPED])
@pytest.mark.parametrize("feed", ["alienvault_otx", "threatfox"], ids=["OTX", "ThreatFox"])
def test_an_entry_a_read_cannot_use_is_skipped_by_every_read(client, raw_driver, monkeypatch, feed, how):
    """2026-12-20 (S2c follow-up): indicator d1's *feed* edge holds its valid record and, beside it, the same record
    with a first key of 25,001 emoji: 50,002 UTF-16 units, past APOC's 50,000 for a key, in an entry of about 25,000
    characters (*how*). No writer writes that key, so every read skips the entry: the levels map (its OTX
    refs read red), K5's and K6's per-pass reads, the build, the settle of a later run and the acceptance checks all
    complete, stored equals fresh, and check 18f names the entry as ``not_entry_form``. Before, the entry was of the
    form, so APOC's parse of it failed every read that met it. 2026-12-21 (owner decision): so with an entry that
    parses and holds a value of another type than the writers give its key. 2026-12-26: it reads as restricted, so the
    settle gives d1 the values of its open records from MISP; writing d1's record again replaces such an entry, which
    starts as the record's own does, and leaves the one that starts with the emoji."""
    import link_kinds

    p = PIDS[0]
    inputs = Inputs()
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p, "mf": [FAMILIES[0]]})
    _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p})
    _add(inputs, "otx_mal", FAMILIES[0], "white", {"pid": PIDS[1]})
    _add(inputs, "tf_ind", DOMAINS[1], "white", {"malware_family": FAMILIES[0].upper()})
    _add(inputs, "otx_ind", DOMAINS[1], "white", {"pulse_id": PIDS[2]})
    inputs.pulses[p] = Pulse(p, "white", indicators=[DOMAINS[0]], cves=[CVES[0]])
    inputs.pulses[PIDS[1]] = Pulse(PIDS[1], "white")
    inputs.pulses[PIDS[2]] = Pulse(PIDS[2], "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (entry,) = _entries(raw_driver, "Indicator", "value", DOMAINS[1], feed)
    bad = _not_of_the_form(entry, how)
    assert how in TYPED or len(bad) < 50_000 < len(bad.encode("utf-16-le")) // 2
    _set_entries(raw_driver, "Indicator", "value", DOMAINS[1], feed, [entry, bad])
    levels = client.read_link_levels()
    assert levels.forced == ((f"alienvault_otx:{PIDS[2]}",) if feed == "alienvault_otx" else ())
    assert link_kinds.read_k5_params(client)["k5_pairs"] is not None
    assert link_kinds.read_k6_params(client)["family_targets"]
    assert all(r.ok for r in hist.build(client, KINDS))
    vfb = _vfb()
    monkeypatch.setattr(vfb, "_post", _post_on(raw_driver))

    def check_the_graph(malformed: int) -> None:
        checks = {c["check"]: c for c in vfb.run_checks(False, False).checks}
        inputs_check = checks["link_inputs_well_formed"]
        assert inputs_check["detail"]["not_entry_form"] == malformed, copy.deepcopy(inputs_check)
        links = checks["links_match_their_records"]
        assert links["ok"] is not False and not links["detail"].get("read_errors"), copy.deepcopy(links)

    check_the_graph(malformed=1)
    touch = _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p, "mf": [FAMILIES[0]]})
    assert _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[touch.uuid], pulses=[])[0], "the settle"
    assert hist.differing(hist.own_links(raw_driver, KINDS), hist.fresh_links(client, KINDS)) == {}
    assert hist.written(hist.build(client, KINDS)) == 0
    left = _entries(raw_driver, "Indicator", "value", DOMAINS[1], feed)
    (own,) = [json.loads(x) for x in left if x != bad]
    dates = {"fs", "ls"}  # of the time MISP gives with the answer, which the first write did not have
    assert {k: v for k, v in own.items() if k not in dates} == json.loads(entry), "the record as MISP holds it"
    assert (bad in left) is (how not in TYPED)
    check_the_graph(malformed=len(left) - 1)


@pytest.mark.parametrize("how", ["{not json", "repeated level", "nested object", "25,001-emoji key", *TYPED])
def test_the_sync_s_fold_skips_an_entry_not_of_the_form(client, raw_driver, monkeypatch, caplog, how):
    """2026-12-20 (S2c follow-up): indicator d0's OTX edge holds one red record (pulse P1), whose entry is then replaced
    by one not of the entry form (*how*: APOC fails on the first and the last; it reads the others, the repeated ``l``
    as white). One ``sync_to_neo4j`` then writes a second record of d0 (pulse P2) and new indicators d1 and d2. The
    sync's fold of the edge reads the entries of the entry form only, as the compiler does: the batch is written
    (before, an entry APOC could not parse failed the whole batch, d1 and d2 included, and no later write could
    replace it), the edge keeps its stored refs beside the new record's (P1 and P2: the compiler reads them red for the
    skipped entry) and its ``tlp`` is red (before, the repeated ``l`` folded it to white). The run's settle succeeds and
    stored equals fresh. The next write of P1's record replaces the entry when it starts with the record's prefix.
    2026-12-21 (owner decision): so with an entry that holds a value of another type than the writers give its key
    (before, the fold failed on a list read as text or a number sorted with texts, and the batch lost its writes)."""
    p1, p2 = PIDS[0], PIDS[1]
    inputs = Inputs()
    first = _add(inputs, "otx_ind", DOMAINS[0], "red", {"pulse_id": p1})
    inputs.pulses[p1] = Pulse(p1, "white", indicators=[DOMAINS[0]])
    inputs.pulses[p2] = Pulse(p2, "white", indicators=[DOMAINS[0]])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    (entry,) = _entries(raw_driver, "Indicator", "value", DOMAINS[0], "alienvault_otx")
    bad = "{not json" if how == "{not json" else _not_of_the_form(entry, how)
    _set_entries(raw_driver, "Indicator", "value", DOMAINS[0], "alienvault_otx", [bad])
    attrs = [_add(inputs, "otx_ind", d, "white", {"pulse_id": p2}) for d in DOMAINS[:3]]
    sync = _misp(inputs).attach(_sync(client))
    items = [sync.parse_attribute(a.misp(), _event(a)) for a in attrs]
    with caplog.at_level(logging.ERROR):
        sync.sync_to_neo4j(rm._dedupe_parsed_items(items))
    _label_all(raw_driver)
    assert not [r for r in caplog.records if "BATCH-PERMANENT-FAILURE" in r.getMessage()]
    rows = _cypher(
        raw_driver,
        "MATCH (n:Indicator)-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
        "RETURN n.value AS v, sf.record_tlps AS x, sf.source_refs AS refs, sf.tlp AS tlp",
    )
    by = {r["v"]: r for r in rows}
    assert set(by) == set(DOMAINS[:3]), "d1 and d2 are written beside d0"
    d0 = by[DOMAINS[0]]
    assert bad in d0["x"] and len(d0["x"]) == 2, "the new record is added; the skipped entry stays"
    assert d0["refs"] == [f"alienvault_otx:{p1}", f"alienvault_otx:{p2}"] and d0["tlp"] == "red", d0
    assert {by[d]["tlp"] for d in DOMAINS[1:3]} == {"white"}
    ok, _results = _settle(sync, client, monkeypatch, None, KINDS)
    assert ok, "the settle"
    assert hist.differing(hist.own_links(raw_driver, KINDS), hist.fresh_links(client, KINDS)) == {}
    assert _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[first.uuid], pulses=[])[0]
    (after,) = _cypher(
        raw_driver,
        "MATCH (:Indicator {value: $v})-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
        "RETURN sf.record_tlps AS x, sf.tlp AS tlp",
        v=DOMAINS[0],
    )
    replaced = bad.startswith(entry[: entry.index(",") + 1])
    assert (bad in after["x"]) is not replaced and (after["tlp"] == "red"), after


# 2026-12-20 (S2c follow-up, owner decision): pulse families enough for the entry the sync writes for one OTX record to
# be about 84,000 characters, past the 50,000 that once left an entry out of the entry form: no writer bounds an entry,
# and length alone never makes one corrupt.
MANY_FAMILIES = [f"family-ascii-{i:05d}" for i in range(4000)]


@pytest.mark.parametrize("families", [1, 4000], ids=["short entry", "84,000-character entry"])
def test_a_long_entry_the_sync_writes_is_of_the_entry_form_and_reads_at_its_level(
    client, raw_driver, monkeypatch, caplog, families
):
    """2026-12-20 (S2c follow-up, owner decision): indicator d0's white OTX record in white pulse P1 names *families*
    pulse families (``OTX_META`` ``mf``), d1's white record is in P1 too, and P1 names CVE cve0. With 4,000 families
    the entry the sync writes for d0 is about 84,000 characters. It is of the entry form (length alone never makes an
    entry corrupt): check 18f names it ``oversized``, not ``not_entry_form``; no ``[LINK-ENTRIES-MALFORMED]`` line is
    logged; nothing is forced; and both K7 links of P1 (d0 -> cve0, d1 -> cve0) are open, as with a short entry.
    Before, an entry past 50,000 characters was not of the form: P1 was forced red and both links were red."""
    import link_kinds
    import link_records

    p1 = PIDS[0]
    inputs = Inputs()
    _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p1, "mf": MANY_FAMILIES[:families]})
    _add(inputs, "otx_ind", DOMAINS[1], "white", {"pulse_id": p1})
    _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p1})
    inputs.pulses[p1] = Pulse(p1, "white", indicators=DOMAINS[:2], cves=[CVES[0]])
    with caplog.at_level(logging.INFO):
        assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
        assert all(r.ok for r in hist.build(client, KINDS))
        levels = client.read_link_levels()
        link_kinds.read_k5_params(client)
        link_kinds.read_k6_params(client)
    assert caplog.records and not [r for r in caplog.records if "[LINK-ENTRIES-MALFORMED]" in r.getMessage()]
    (entry,) = _entries(raw_driver, "Indicator", "value", DOMAINS[0], "alienvault_otx")
    assert link_records.has_entry_form(entry, link_records.RECORD_TLPS)
    assert (len(entry) > 80_000) is (families == 4000), len(entry)
    assert levels.forced == ()
    ref = f"alienvault_otx:{p1}"
    links = hist.own_links(raw_driver, KINDS)[K7]
    starts = {_node_uuid(raw_driver, "Indicator", "value", d) for d in DOMAINS[:2]}
    assert {s for s, _ in links} == starts and len(links) == 2
    for link in links.values():
        assert not link.get("tlp") and not link.get("restricted_refs") and link.get("source_refs") == [ref], link
    assert hist.differing(hist.own_links(raw_driver, KINDS), hist.fresh_links(client, KINDS)) == {}
    vfb = _vfb()
    monkeypatch.setattr(vfb, "_post", _post_on(raw_driver))
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    (check,) = rep.checks
    detail = check["detail"]
    assert (detail["not_entry_form"], detail["oversized"]) == (0, 1 if families == 4000 else 0), copy.deepcopy(check)


def _corrupt_own_entry(monkeypatch, key: str) -> None:
    """The sync writes the entry of record *key* with ``"l":"white"`` appended: a repeated key, which no writer makes
    (``link_records.encode`` writes each key once), so the row's own entry is not of the entry form at its write."""
    import link_records

    real = link_records.record_entry

    def entry(record: Dict[str, Any]) -> str:
        text = real(record)
        return text[:-1] + ',"l":"white"}' if record.get("a") == key else text

    monkeypatch.setattr(link_records, "record_entry", entry)


@pytest.mark.parametrize("when", ["new edge", "new pulse"])
def test_a_record_whose_own_entry_is_corrupt_keeps_its_refs_on_its_edge_and_reads_them_red(
    client, raw_driver, monkeypatch, when
):
    """2026-12-20 (S2c follow-up): indicator d0's one OTX record is red, tagged ``zone:energy`` with the industry
    Energy, in white pulses that each name a CVE (a K7 report join). The entry the sync writes for it is not of the
    entry form (a repeated ``l``, injected before the write: no writer makes one), so the fold skips the row's own
    entry. The edge still keeps the row's refs, event and zones beside its stored ones: every pulse the record cites
    reaches ``source_refs``, the levels map reads it red (owner decision D3) and the record's links to the CVEs are
    red, as the record is. *when*: the entry is corrupt at the edge's first write (``new edge``: pulse P1), or a later
    read of the record adds pulse P1 (``new pulse``: P0 was on the edge, P1 is new to it). Before, the fold dropped the
    row's values: ``new edge`` left ``source_refs`` and ``misp_event_ids`` empty and ``new pulse`` left P1 out, so P1
    was not forced and the link d0 -> cve1 was open."""
    import link_records

    p0, p1 = PIDS[0], PIDS[1]
    inputs = Inputs()
    meta: Dict[str, Any] = {"otx_industries": ["Energy"]}
    if when == "new edge":
        rec = _add(inputs, "otx_ind", DOMAINS[0], "red", dict(meta, pulse_id=p1), ["zone:energy"])
        _corrupt_own_entry(monkeypatch, rec.uuid)
    else:
        rec = _add(inputs, "otx_ind", DOMAINS[0], "red", dict(meta, pulse_id=p0), ["zone:energy"])
        _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p0})
        inputs.pulses[p0] = Pulse(p0, "white", indicators=[DOMAINS[0]], cves=[CVES[0]])
    _add(inputs, "otx_cve", CVES[1], "white", {"pulse_id": p1})
    inputs.pulses[p1] = Pulse(p1, "white", indicators=[DOMAINS[0]], cves=[CVES[1]])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    if when == "new pulse":
        rec.meta = dict(meta, pulse_id=p0, report_ids=[p0, p1])
        _corrupt_own_entry(monkeypatch, rec.uuid)
        assert _sync_run(client, raw_driver, monkeypatch, inputs, attrs=[rec.uuid], pulses=[])[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (edge,) = _cypher(
        raw_driver,
        "MATCH (:Indicator {value: $v})-[sf:SOURCED_FROM]->(:Source {source_id: 'alienvault_otx'}) "
        "RETURN sf.record_tlps AS x, sf.source_refs AS refs, sf.misp_event_ids AS events, sf.zones AS zones, "
        "sf.stated_zones AS stated, sf.stated_refs AS stated_refs, sf.tlp AS tlp",
        v=DOMAINS[0],
    )
    (entry,) = edge["x"]
    assert entry.startswith(link_records.record_prefix(rec.uuid))
    assert not link_records.has_entry_form(entry, link_records.RECORD_TLPS)
    refs = [f"alienvault_otx:{p}" for p in ((p0, p1) if when == "new pulse" else (p1,))]
    assert (edge["refs"], edge["events"], edge["tlp"]) == (refs, [rec.event], "red"), edge["refs"]
    assert (edge["zones"], edge["stated"]) == (["energy"], ["energy"])
    assert edge["stated_refs"] == [f"energy|alienvault_otx:{p0 if when == 'new pulse' else p1}"]
    assert set(refs) <= set(client.read_link_levels().forced)
    links = hist.own_links(raw_driver, KINDS)[K7]
    assert len(links) == (2 if when == "new pulse" else 1)
    for link in links.values():
        assert link.get("tlp") == "red" and not link.get("sources"), link
    assert hist.differing(hist.own_links(raw_driver, KINDS), hist.fresh_links(client, KINDS)) == {}


@pytest.mark.parametrize("where", ["report join", "pair without a pulse id"])
def test_a_repeated_level_reads_as_a_corrupt_entry(client, raw_driver, monkeypatch, where):
    """A red OTX record with ``"l":"white"`` appended: APOC keeps a repeated key's last value, so a reader that took
    it as valid read the record white and opened its link. It is not of the entry form, so it is corrupt: in a report
    join (indicator d0's red record raises CVE link d0 -> cve0 of white pulse P) its edge's refs read red (forced), and
    for a pair without a pulse id (the malware's own red OTX record) it reads as a red record. The link stays red,
    stored equals fresh, and check 18f names the entry as ``not_entry_form``."""
    p1, p2, p3 = PIDS[0], PIDS[1], PIDS[2]
    inputs = Inputs()
    if where == "report join":
        _add(inputs, "otx_ind", DOMAINS[0], "red", {"pulse_id": p1})
        _add(inputs, "otx_cve", CVES[0], "white", {"pulse_id": p1})
        inputs.pulses[p1] = Pulse(p1, "white", indicators=[DOMAINS[0]], cves=[CVES[0]])
        kind, (label, key, value) = K7, ("Indicator", "value", DOMAINS[0])
    else:
        _add(inputs, "otx_mal", FAMILIES[0], "red", {"pid": p2})
        _add(inputs, "otx_act", ACTORS[0], "white", {"pid": p3})
        _add(inputs, "otx_ind", DOMAINS[0], "white", {"pulse_id": p1, "pa": [f"{FAMILIES[0]}::{ACTORS[0]}"]})
        for p in (p1, p2, p3):
            inputs.pulses[p] = Pulse(p, "white")
        kind, (label, key, value) = K5, ("Malware", "name", FAMILIES[0])
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    assert all(r.ok for r in hist.build(client, KINDS))
    (before,) = hist.own_links(raw_driver, KINDS)[kind].values()
    assert before.get("tlp") == "red", before
    (entry,) = _entries(raw_driver, label, key, value, "alienvault_otx")
    _set_entries(raw_driver, label, key, value, "alienvault_otx", [_not_of_the_form(entry, "repeated level")])
    assert all(r.ok for r in hist.build(client, KINDS))
    (link,) = hist.own_links(raw_driver, KINDS)[kind].values()
    assert link.get("tlp") == "red" and not link.get("sources") and not link.get("source_refs"), link
    assert hist.differing(hist.own_links(raw_driver, [kind]), hist.fresh_links(client, [kind])) == {}
    assert hist.written(hist.build(client, KINDS)) == 0
    vfb = _vfb()
    monkeypatch.setattr(vfb, "_post", _post_on(raw_driver))
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    (check,) = rep.checks
    assert check["ok"] is False and check["detail"]["not_entry_form"] == 1, copy.deepcopy(check)


def test_the_malformed_counters_and_18f_count_the_entries_the_compiler_skips(client, raw_driver, monkeypatch, caplog):
    """Four entries not of the entry form on indicators' OTX edges (one APOC fails on, three it parses): the levels
    map counts four, K5's two whole-graph reads (the marks and the pair table) four each, and check 18f's
    ``not_entry_form`` four; a well-formed entry is counted by none. Before they are planted, a build and the reads
    skip nothing, so no ``[LINK-ENTRIES-MALFORMED]`` line is logged (a count of 0 logs nothing: the levels map, the
    per-pass reads and every batch)."""
    import link_kinds

    inputs = Inputs()
    for i, d in enumerate(DOMAINS):
        _add(inputs, "otx_ind", d, "white", {"pulse_id": PIDS[i], "sap": [PIDS[i]]})
        inputs.pulses[PIDS[i]] = Pulse(PIDS[i], "white")
    assert _sync_run(client, raw_driver, monkeypatch, inputs)[0]
    with caplog.at_level(logging.INFO):
        assert all(r.ok for r in hist.build(client, KINDS))
        link_kinds.read_k5_params(client)
    assert caplog.records and not [r for r in caplog.records if "[LINK-ENTRIES-MALFORMED]" in r.getMessage()]
    shapes = ["nested object", "22-digit number", "joined objects"]
    for d, how in zip(DOMAINS[:3], shapes, strict=True):
        (entry,) = _entries(raw_driver, "Indicator", "value", d, "alienvault_otx")
        _set_entries(raw_driver, "Indicator", "value", d, "alienvault_otx", [entry, _not_of_the_form(entry, how)])
    (entry,) = _entries(raw_driver, "Indicator", "value", DOMAINS[3], "alienvault_otx")
    _set_entries(raw_driver, "Indicator", "value", DOMAINS[3], "alienvault_otx", sorted([entry, "{not json"]))
    map_before, k5_before = _malformed_counted(), _malformed_counted(K5)
    levels = client.read_link_levels()
    assert _malformed_counted() - map_before == 4
    assert sorted(levels.forced) == sorted(f"alienvault_otx:{p}" for p in PIDS)
    link_kinds.read_k5_params(client)
    assert _malformed_counted(K5) - k5_before == 8
    vfb = _vfb()
    monkeypatch.setattr(vfb, "_post", _post_on(raw_driver))
    rep = vfb.Report()
    vfb._link_input_checks(rep)
    (check,) = rep.checks
    assert check["ok"] is False and check["detail"]["not_entry_form"] == 4, copy.deepcopy(check)
