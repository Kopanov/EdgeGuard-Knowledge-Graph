"""Curated packages (2026-10): claims about existing entities, imported once through MISP.

A package (e.g. ``YYYY-MM-DD_EdgeGuard_curated_package``) becomes one MISP event; each
actor / malware attribute names an existing node and carries its claims in a
``CURATED_CLAIMS:`` comment. The sync writes every claim as a fact on its subject's edge to the
curated source, and the link compiler writes the link from it when the object is in the graph —
a package never creates nodes and never changes the node it names. The claim's label is the
package's curated one at 0.85; a stronger open assertion of the same link keeps its own. The
claim's source goes into ``r.sources`` and its record id into ``r.source_refs``.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import re
import sys
import uuid
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

os.environ.setdefault("NEO4J_PASSWORD", "test-pw-curated-packages")
os.environ.setdefault("MISP_API_KEY", "test-key-curated-packages")

import link_tlp  # noqa: E402
import relationship_provenance as rp  # noqa: E402
import run_misp_to_neo4j  # noqa: E402
import source_registry  # noqa: E402
from neo4j_client import Neo4jClient  # noqa: E402
from relationship_provenance import CURATED_CLAIMS_PREFIX, CURATED_PREDICATES  # noqa: E402
from run_misp_to_neo4j import MISPToNeo4jSync, _curated_claim_rows, _parse_curated_claims  # noqa: E402


@pytest.fixture(scope="module")
def importer():
    spec = importlib.util.spec_from_file_location(
        "import_curated_package", _ROOT / "scripts" / "import_curated_package.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _claims_comment(claims, tail=""):
    return CURATED_CLAIMS_PREFIX + json.dumps({"c": claims}) + (("\n" + tail) if tail else "")


# --------------------------------------------------------------------------- labels
class TestLabels:
    def test_registered_curated_source_has_its_own_label(self):
        assert source_registry.curated_label_for("coreideas") == "coreideas_curated"

    @pytest.mark.parametrize("source", ["some_new_package", "misp_galaxy", "nvd", None, ""])
    def test_everything_else_is_curated_other(self, source):
        assert source_registry.curated_label_for(source) == "curated_other"


# --------------------------------------------------------------------------- parsing
class TestClaims:
    def test_parse(self):
        assert _parse_curated_claims("MITRE_USES_TECHNIQUES:{}") is None
        assert _parse_curated_claims("") is None
        assert _parse_curated_claims(CURATED_CLAIMS_PREFIX + "{not json") == []
        claims = [{"p": "uses_technique", "o": "t1566"}]
        assert _parse_curated_claims(_claims_comment(claims, "a description that is ignored")) == claims

    def test_actor_claims_become_rows(self):
        claims = [
            {"p": "uses_technique", "o": "t1566.001", "src": "coreideas", "id": "c1"},
            {"p": "uses_malware", "o": "emotet", "src": "misp_galaxy", "id": "u-1"},
            {"p": "uses_tool", "o": "s0002"},
            {"p": "exploits", "o": "cve-2021-44228", "id": "c3"},
            {"p": "implements_technique", "o": "T1486"},  # malware-only predicate: skipped
            {"p": "uses_technique", "o": ""},  # no object: skipped
        ]
        rows = _curated_claim_rows(claims, "ThreatActor", {"name": "apt29"}, "coreideas", "88")
        assert [(r["rel_type"], r["to_type"], r["to_key"]) for r in rows] == [
            ("EMPLOYS_TECHNIQUE", "Technique", {"mitre_id": "T1566.001"}),
            ("USES_MALWARE", "Malware", {"name": "emotet"}),
            ("USES_TOOL", "Tool", {"mitre_id": "S0002"}),
            ("EXPLOITS", "CVE", {"cve_id": "CVE-2021-44228"}),
        ]
        assert {r["match_type"] for r in rows} == {"coreideas_curated"}, (
            "the package's label, whatever the claim source"
        )
        assert {r["confidence"] for r in rows} == {0.85}
        assert [r["source"] for r in rows] == ["coreideas", "misp_galaxy", "coreideas", "coreideas"]
        assert [r["source_refs"] for r in rows] == [["coreideas:c1"], ["misp_galaxy:u-1"], [], ["coreideas:c3"]]
        assert all(r["from_key"] == {"name": "apt29"} and r["misp_event_id"] == "88" for r in rows)

    def test_malware_claims_become_rows(self):
        claims = [{"p": "implements_technique", "o": "T1486"}, {"p": "exploits", "o": "CVE-2017-11882"}]
        rows = _curated_claim_rows(claims, "Malware", {"name": "lockbit"}, "unregistered_pkg", "9")
        assert [r["rel_type"] for r in rows] == ["IMPLEMENTS_TECHNIQUE", "EXPLOITS"]
        assert {r["match_type"] for r in rows} == {"curated_other"}

    def test_predicates_cover_only_types_the_writer_handles(self):
        rel_types = {target[0] for by_subject in CURATED_PREDICATES.values() for target in by_subject.values()}
        assert rel_types == {"EMPLOYS_TECHNIQUE", "IMPLEMENTS_TECHNIQUE", "USES_MALWARE", "USES_TOOL", "EXPLOITS"}


# --------------------------------------------------------------------------- parse_attribute
def _syncer():
    s = MISPToNeo4jSync.__new__(MISPToNeo4jSync)
    s.neo4j = MagicMock()
    s.stats = {"errors": 0}
    return s


def _attr(attr_type, value, comment):
    return {
        "type": attr_type,
        "value": value,
        "comment": comment,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "Tag": [{"name": "source:CoreIdeas"}, {"name": "tlp:amber"}, {"name": "sector:energy"}],
    }


class TestParseAttribute:
    EVENT = {"id": "321", "info": "2026-10-20_EdgeGuard_CoreIdeas_package", "Tag": [{"name": "EdgeGuard"}]}

    def test_curated_actor_names_the_node_and_changes_nothing_on_it(self):
        comment = _claims_comment([{"p": "uses_technique", "o": "T1566", "src": "misp_galaxy", "id": "g1"}], "prose")
        item, rels = _syncer().parse_attribute(_attr("threat-actor", "apt29", comment), self.EVENT)
        assert item["tag"] == "coreideas"
        assert item["description"] == "" and item["zone"] == [] and item["tlp"] == ""
        assert item["uses_techniques"] == [] and "reported_techniques" not in item  # 2026-11-30: rt is not read
        # 2026-12-23: a technique claim is a fact only, under the claim's own source; the link compiler writes its link
        assert rels == []
        (fact,) = item["curated_facts"]["facts"]
        assert (fact["t"], fact["k"], fact["f"], fact["r"]) == (
            "EMPLOYS_TECHNIQUE",
            "T1566",
            "misp_galaxy",
            ["misp_galaxy:g1"],
        )

    def test_curated_malware_adds_no_types(self):
        comment = _claims_comment([{"p": "implements_technique", "o": "T1486"}])
        item, rels = _syncer().parse_attribute(_attr("malware-type", "lockbit", comment), self.EVENT)
        assert item["malware_types"] == [] and item["description"] == "" and item["zone"] == [] and item["tlp"] == ""
        assert rels == [] and [f["t"] for f in item["curated_facts"]["facts"]] == ["IMPLEMENTS_TECHNIQUE"]

    def test_curated_items_are_never_merged_as_nodes(self):
        """MERGE would create a node the graph lacks; a package only names existing nodes."""
        comment = _claims_comment([{"p": "uses_technique", "o": "T1566"}])
        syncer = _syncer()
        curated, _ = syncer.parse_attribute(_attr("threat-actor", "a-name-the-graph-lacks", comment), self.EVENT)
        # 2026-12-19 (S1b, S1-4.6): the ordinary attribute names a feed; one of the curated source without claims
        # writes no node either (``curated_source_items_skipped``, tests/test_link_facts_sync.py).
        feed_attr = dict(
            _attr("threat-actor", "apt29", "profile"), Tag=[{"name": "source:MISP"}, {"name": "tlp:amber"}]
        )
        ordinary, _ = syncer.parse_attribute(feed_attr, self.EVENT)
        stray, _ = syncer.parse_attribute(_attr("threat-actor", "apt28", "profile"), self.EVENT)
        assert curated["curated"] is True and ordinary["curated"] is False and stray["curated"] is False
        syncer._sync_to_neo4j_chunk = MagicMock(return_value=(1, 0))
        syncer.sync_to_neo4j([curated, ordinary, stray])
        merged = [i for call in syncer._sync_to_neo4j_chunk.call_args_list for i in call.args[0]]
        assert merged == [ordinary]
        syncer._sync_to_neo4j_chunk.reset_mock()
        assert syncer.sync_to_neo4j([curated]) == (0, 0, [])
        syncer._sync_to_neo4j_chunk.assert_not_called()

    def test_ordinary_actor_attribute_is_unchanged(self):
        item, _ = _syncer().parse_attribute(_attr("threat-actor", "apt29", "An actor profile"), self.EVENT)
        assert item["description"] == "An actor profile" and item["tlp"] == "amber"


# --------------------------------------------------------------------------- writer
def _capturing_client():
    client = Neo4jClient.__new__(Neo4jClient)
    client.driver = MagicMock()
    captured: list = []

    def run(query, **kwargs):
        if kwargs.get("rows") is not None:
            captured.append((query, list(kwargs["rows"])))
        return MagicMock()

    session = MagicMock()
    session.run = run
    session.__enter__ = lambda s: s
    session.__exit__ = lambda *a: False
    client.driver.session.return_value = session
    return client, captured


class TestWriter:
    def test_a_curated_claim_of_any_kind_has_no_template(self, caplog):
        """2026-12-23: the link compiler writes every curated claim's link from its fact (the claim's subject is the node
        that holds the fact, never found by an alias); such a row reaches no statement and is named as dropped."""
        rows = _one_claim_of_each_kind()
        assert (
            {(r["rel_type"], r["from_type"], r["to_type"]) for r in rows}
            == {
                (rel, start, end) for ends in rp.CURATED_PREDICATES.values() for start, (rel, end, _key) in ends.items()
            }
            <= set(link_tlp.COMPILED_KINDS)
        )
        with caplog.at_level(logging.ERROR, logger="neo4j_client"):
            client, captured = _capturing_client()
            result = client.create_misp_relationships_batch(rows, source_id="misp")
        assert captured == [] and (int(result), result.unknown_type) == (0, len(rows))
        assert len([r for r in caplog.records if "[REL-UNKNOWN-TYPE]" in r.getMessage()]) == 5  # EXPLOITS/CVE once

    def test_an_indicator_s_exploits_row_has_no_template_either(self, caplog):
        """2026-12-23: the link compiler writes an indicator's EXPLOITS from its CVE tag's fact."""
        rel = {
            "rel_type": "EXPLOITS",
            "from_type": "Indicator",
            "from_key": {"value": "1.2.3.4", "indicator_type": "ipv4"},
            "to_type": "Vulnerability",
            "to_key": {"cve_id": "CVE-2021-44228"},
            "match_type": "cve_tag",
        }
        with caplog.at_level(logging.ERROR, logger="neo4j_client"):
            client, captured = _capturing_client()
            result = client.create_misp_relationships_batch([rel], source_id="misp")
        assert captured == [] and (int(result), result.unknown_type) == (0, 1)
        assert [r for r in caplog.records if "[REL-UNKNOWN-TYPE] EXPLOITS/Vulnerability" in r.getMessage()]


def _client_and_run(rows):
    client, captured = _capturing_client()
    client.create_misp_relationships_batch(rows, source_id="misp")
    return client, captured


def _one_claim_of_each_kind():
    """Rows of one claim per kind (actor and malware subjects); the link compiler writes the links of all six."""
    actor = _curated_claim_rows(
        [
            {"p": "uses_technique", "o": "T1566", "id": "a"},
            {"p": "uses_malware", "o": "emotet", "id": "b"},
            {"p": "uses_tool", "o": "S0002", "id": "c"},
            {"p": "exploits", "o": "CVE-2021-44228", "id": "d"},
        ],
        "ThreatActor",
        {"name": "apt29"},
        "coreideas",
        "5",
    )
    malware = _curated_claim_rows(
        [{"p": "implements_technique", "o": "T1486", "id": "e"}, {"p": "exploits", "o": "CVE-2017-11882", "id": "f"}],
        "Malware",
        {"name": "lockbit"},
        "coreideas",
        "5",
    )
    return actor + malware


class TestFeedTemplates:
    def test_feed_templates_keep_the_stronger_evidence_rule(self):
        """A row moves a link's label and confidence to stronger evidence only (open-view mode ``max``)."""
        rel = {
            "rel_type": "EMPLOYS_TECHNIQUE",
            "from_type": "Campaign",
            "from_key": {"name": "operation one"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1566"},
            "confidence": 0.8,
            "match_type": "misp_attribute_tag",
        }
        ((query, _rows),) = _client_and_run([rel])[1]
        assert (
            rp.open_view_set(
                "r", "row.match_type", "row.confidence", "max", cited="row.cited_ids", times=("imported_at",)
            )
            in query
        )


# --------------------------------------------------------------------------- import script
def _package(**overrides):
    package = {
        "name": "2026-10-20_EdgeGuard_CoreIdeas_package",
        "source": "coreideas",
        "tlp": "amber",
        "entities": [
            {"kind": "threat_actor", "name": "apt29", "claims": [{"p": "uses_technique", "o": "T1566", "id": "c1"}]},
            {
                "kind": "malware",
                "name": "lockbit",
                "claims": [
                    {"p": "exploits", "o": "CVE-2023-4966", "src": "misp_galaxy", "id": "g1"},
                    {"p": "uses_malware", "o": "x"},  # actor-only predicate on malware: skipped
                ],
            },
        ],
    }
    package.update(overrides)
    return package


class TestImportScript:
    def test_valid_package_summary(self, importer):
        errors, warnings, summary = importer.validate(_package())
        assert errors == []
        assert len(warnings) == 1 and "not allowed for Malware" in warnings[0]
        assert summary["label"] == "coreideas_curated"
        assert summary["claims"] == 2 and summary["claims_skipped"] == 1
        assert summary["by_claim_source"] == {"coreideas": 1, "misp_galaxy": 1}

    @pytest.mark.parametrize(
        "overrides, fragment",
        [
            ({"name": "Core Ideas package"}, "must contain 'EdgeGuard'"),
            ({"source": "nvd"}, "is a feed"),
            ({"tlp": "purple"}, "tlp"),
            ({"entities": []}, "non-empty list"),
            ({"entities": [{"kind": "campaign", "name": "x", "claims": []}]}, "kind"),
            (
                {
                    "entities": [
                        {"kind": "threat_actor", "name": "APT29", "claims": [{"p": "uses_technique", "o": "T1"}]},
                        {"kind": "threat_actor", "name": "apt29", "claims": [{"p": "uses_technique", "o": "T2"}]},
                    ]
                },
                "appears twice",
            ),
        ],
    )
    def test_invalid_packages_are_refused(self, importer, overrides, fragment):
        errors, _, _ = importer.validate(_package(**overrides))
        assert any(fragment in e for e in errors), errors

    def test_unregistered_package_source_is_refused(self, importer):
        """2026-10: the package's source asserts every claim that names none, so it must be a
        registered curated source (it used to be imported as ``curated_other``)."""
        errors, _, _ = importer.validate(_package(source="partner_pkg"))
        assert any("'partner_pkg' is not a registered curated source" in e for e in errors), errors

    def test_registered_curated_source_without_a_label_gets_curated_other(self, importer):
        errors, _, summary = importer.validate(_package(source="misp_galaxy"))
        assert errors == [] and summary["label"] == "curated_other"

    def test_comment_budget(self, importer):
        many = [{"p": "uses_technique", "o": f"T{n:04d}", "id": "x" * 40} for n in range(1500)]
        errors, _, _ = importer.validate(_package(entities=[{"kind": "threat_actor", "name": "a", "claims": many}]))
        assert any("comment budget" in e for e in errors)

    def test_event(self, importer):
        event = importer.build_event(_package())["Event"]
        assert event["info"] == "2026-10-20_EdgeGuard_CoreIdeas_package"
        assert event["distribution"] == 0 and event["published"] is False
        assert [t["name"] for t in event["Tag"]] == ["EdgeGuard", "source:CoreIdeas", "tlp:amber"]
        actor, malware = event["Attribute"]
        assert (actor["type"], actor["value"], actor["to_ids"]) == ("threat-actor", "apt29", False)
        assert actor["Tag"] == [{"name": "source:CoreIdeas"}, {"name": "tlp:amber"}], "the package TLP on the attribute"
        assert actor["comment"].startswith(CURATED_CLAIMS_PREFIX)
        # every claim names its source (the package's when the claim gives none)
        assert _parse_curated_claims(actor["comment"]) == [
            {"p": "uses_technique", "o": "T1566", "src": "coreideas", "id": "c1"}
        ]
        assert malware["type"] == "malware-type"
        assert _parse_curated_claims(malware["comment"]) == [
            {"p": "exploits", "o": "CVE-2023-4966", "src": "misp_galaxy", "id": "g1"}
        ], "invalid claims are not carried into MISP"

    def test_an_entity_keeps_its_attribute_uuid_at_every_import(self, importer):
        """The graph keys a claim by its attribute, so the same package pushed again replaces its claims (2026-12-24)."""

        def uuids(**overrides):
            return [a["uuid"] for a in importer.build_event(_package(**overrides))["Event"]["Attribute"]]

        actor, malware = uuids()
        assert actor != malware and str(uuid.UUID(actor)) == actor
        claims = [{"p": "uses_technique", "o": "T1059", "id": "c7"}]
        respelled = [{"kind": "threat_actor", "name": " APT29 ", "claims": claims}]
        assert uuids(tlp="white", entities=respelled) == [actor], "whatever its level, claims and spelling"
        as_malware = [{"kind": "malware", "name": "apt29", "claims": [{"p": "exploits", "o": "CVE-2023-4966"}]}]
        assert uuids(entities=as_malware) != [actor]
        assert uuids(name="2026-11-20_EdgeGuard_CoreIdeas_package")[0] != actor, "two packages can name one entity"

    def test_sync_reads_the_event_it_builds(self, importer):
        """Round trip: the importer's attribute, parsed by the sync, yields the package's claims."""
        attr = dict(
            importer.build_event(_package())["Event"]["Attribute"][0], uuid="11111111-2222-3333-4444-555555555555"
        )
        event = {"id": "7", "info": "2026-10-20_EdgeGuard_CoreIdeas_package", "Tag": [{"name": "EdgeGuard"}]}
        item, rels = _syncer().parse_attribute(attr, event)
        assert item["tag"] == "coreideas"
        assert rels == [], "a technique claim is a fact only; the link compiler writes its link"
        assert [(f["t"], f["k"], f["r"]) for f in item["curated_facts"]["facts"]] == [
            ("EMPLOYS_TECHNIQUE", "T1566", ["coreideas:c1"])
        ]

    def test_a_claim_of_an_unregistered_source_writes_nothing(self):
        """Defence in depth (2026-10): an event the importer refuses — written by hand or by an
        older importer — writes no fact and no link, and its source's name reaches neither."""
        comment = _claims_comment([{"p": "uses_malware", "o": "emotet", "src": "partner_pkg", "id": "c1"}])
        attr = dict(
            _attr("threat-actor", "apt29", comment), Tag=[{"name": "source:partner_pkg"}, {"name": "tlp:amber"}]
        )
        event = {"id": "8", "info": "2026-10-20_EdgeGuard_partner_package", "Tag": [{"name": "EdgeGuard"}]}
        item, rels = _syncer().parse_attribute(attr, event)
        assert item["tag"] == "misp", "unknown source tags still map to misp at the attribute level"
        assert rels == [] and item["curated_facts"]["facts"] == [] and item["curated_facts"]["unregistered"] == 1
        assert "partner_pkg" not in json.dumps(item["curated_facts"])

    @pytest.mark.parametrize(
        "payload",
        [
            [{"id": "1", "info": "2026-10-20_EdgeGuard_CoreIdeas_package"}],
            {"response": [{"id": "1", "info": "2026-10-20_EdgeGuard_CoreIdeas_package"}]},
            [{"Event": {"id": "1", "info": "2026-10-20_EdgeGuard_CoreIdeas_package"}}],
            {"response": [{"Event": {"id": "1", "info": "2026-10-20_EdgeGuard_CoreIdeas_package"}}]},
        ],
        ids=["flat", "response", "wrapped", "response-wrapped"],
    )
    def test_duplicate_check_reads_every_index_shape(self, importer, payload):
        assert importer._index_infos(payload) == ["2026-10-20_EdgeGuard_CoreIdeas_package"]

    def test_duplicate_check_tolerates_junk(self, importer):
        assert importer._index_infos(None) == [] and importer._index_infos({"errors": "x"}) == []
        assert importer._index_infos([1, "x", {"Event": "not a dict"}]) == []

    def test_dry_run_writes_nothing(self, importer, tmp_path, capsys):
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(_package()))
        assert importer.main([str(path)]) == 0
        assert "dry run, nothing written" in capsys.readouterr().out


# --------------------------------------------------------------------------- claims without a link
class TestClaimsWithoutALink:
    """A claim whose subject or object is not in the graph gives no link (2026-10); the run says how many, once, after
    the settle, from the graph (2026-12-23, ``_count_curated_claims``). The read itself runs on a real Neo4j in
    ``tests/test_link_kinds_curated_claims_neo4j.py``."""

    def _count(self, monkeypatch, caplog, found, **stats):
        sync = MISPToNeo4jSync(neo4j_client=MagicMock())
        sync.stats.update({"curated_claims_read": 4, **stats})
        read = MagicMock(side_effect=found) if isinstance(found, Exception) else MagicMock(return_value=found)
        monkeypatch.setattr(run_misp_to_neo4j.link_kinds, "read_curated_claims", read)
        with caplog.at_level(logging.INFO, logger="run_misp_to_neo4j"):
            sync._count_curated_claims()
        return sync, read, [r for r in caplog.records if r.getMessage().startswith("[CURATED]")]

    def test_the_claims_without_a_link_are_counted_with_a_sample(self, monkeypatch, caplog):
        ends = [("CVE", "CVE-2099-0001"), ("Malware", "ghostware"), ("Tool", "S0002")]
        found = {"claims": 4, "linked": 1, "ends": ends}
        sync, read, (line,) = self._count(monkeypatch, caplog, found, curated_claims_subject_missing=2)
        assert read.call_args.args == (sync.neo4j, run_misp_to_neo4j.CURATED_MISSING_SAMPLE)
        assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (1, 5)
        assert line.levelno == logging.WARNING
        message = line.getMessage()
        assert "1 of 6 curated claim(s) have their link; 5 do not: the subject (2)" in message
        # 2026-12-19 (S1b): an end keyed by an id is named; an end keyed by its name is logged by its label only
        for name in ("Malware (name not logged)", "CVE 'CVE-2099-0001'", "Tool 'S0002'"):
            assert name in message
        assert "ghostware" not in message

    def test_info_when_every_claim_has_its_link(self, monkeypatch, caplog):
        sync, _read, (line,) = self._count(monkeypatch, caplog, {"claims": 4, "linked": 4, "ends": []})
        assert line.levelno == logging.INFO and "4 of 4 curated claim(s) have their link" in line.getMessage()
        assert (sync.stats["curated_claims_attached"], sync.stats["curated_claims_unattached"]) == (4, 0)

    def test_a_failed_read_is_said_and_fails_nothing(self, monkeypatch, caplog):
        sync, _read, (line,) = self._count(monkeypatch, caplog, RuntimeError("no answer"))
        assert line.levelno == logging.WARNING and "RuntimeError" in line.getMessage()
        assert "no answer" not in line.getMessage() and sync.stats["curated_claims_unattached"] == 0

    def test_a_run_that_read_no_claim_reads_nothing(self, monkeypatch, caplog):
        _sync, read, lines = self._count(monkeypatch, caplog, {"claims": 9}, curated_claims_read=0)
        assert not read.called and lines == []


# --------------------------------------------------------------------------- TLP of curated links
class TestCuratedLinkTlp:
    """TLP fix (2026-10): the package's TLP marks every claim's link. The level was on the MISP
    event only, the sync blanked it for curated attributes, and an SRO takes its marking from
    its endpoints only — so curated links exported as TLP:WHITE."""

    @pytest.mark.parametrize("tlp", [None, "", "  "])
    def test_importer_requires_a_tlp_level(self, importer, tlp):
        package = _package()
        if tlp is None:
            del package["tlp"]
        else:
            package["tlp"] = tlp
        errors, _, _ = importer.validate(package)
        assert any("missing 'tlp'" in e for e in errors), errors

    def test_importer_tags_every_attribute_with_the_package_tlp(self, importer):
        event = importer.build_event(_package(tlp=" Amber+Strict "))["Event"]
        assert {"name": "tlp:amber+strict"} in event["Tag"]
        assert event["Attribute"] and all({"name": "tlp:amber+strict"} in a["Tag"] for a in event["Attribute"])

    def test_sync_carries_the_attribute_tlp_into_the_claim_rows(self, importer):
        attr = dict(
            importer.build_event(_package(tlp="red"))["Event"]["Attribute"][0],
            uuid="11111111-2222-3333-4444-555555555555",
        )
        event = {"id": "7", "info": "2026-10-20_EdgeGuard_CoreIdeas_package", "Tag": [{"name": "EdgeGuard"}]}
        item, rels = _syncer().parse_attribute(attr, event)
        assert item["tlp"] == "", "the node's own TLP is still not touched"
        assert [f["l"] for f in item["curated_facts"]["facts"]] == ["red"]

    def test_an_event_tagged_before_attributes_were_tagged_gives_its_level(self):
        """Events imported before 2026-10 carry the TLP on the event only."""
        comment = _claims_comment([{"p": "uses_malware", "o": "emotet"}])
        attr = _attr("threat-actor", "apt29", comment)
        attr["Tag"] = [{"name": "source:CoreIdeas"}]
        event = {"id": "9", "info": "x_EdgeGuard_y", "Tag": [{"name": "EdgeGuard"}, {"name": "tlp:amber"}]}
        item, _rels = _syncer().parse_attribute(attr, event)
        assert [f["l"] for f in item["curated_facts"]["facts"]] == ["amber"]

    def test_the_attribute_level_wins_over_the_event_level(self):
        comment = _claims_comment([{"p": "exploits", "o": "CVE-2017-11882"}])
        attr = _attr("malware-type", "lockbit", comment)  # tagged tlp:amber
        event = {"id": "9", "info": "x_EdgeGuard_y", "Tag": [{"name": "tlp:green"}]}
        item, _rels = _syncer().parse_attribute(attr, event)
        assert [f["l"] for f in item["curated_facts"]["facts"]] == ["amber"]

    def test_feed_templates_write_the_least_level_too(self):
        """2026-11-29: every template writes ``r.tlp`` from the link's assertions; the row carries its level."""
        rel = {
            # (a campaign's technique row; the technique links of an actor or a malware are the link compiler's)
            "rel_type": "EMPLOYS_TECHNIQUE",
            "from_type": "Campaign",
            "from_key": {"name": "operation one"},
            "to_type": "Technique",
            "to_key": {"mitre_id": "T1059"},
            "confidence": 0.6,
            "match_type": "otx_pulse",
            "tlp": "red",
        }
        ((query, rows),) = _client_and_run([rel])[1]
        assert rows[0]["tlp"] == "red"
        assert "SET r.tlp = CASE " in query and "THEN row.tlp ELSE r.tlp END" not in query


# --------------------------------------------------------------------------- who may assert a claim
class TestClaimSources:
    """Claim source fix (2026-10): only a registered curated source (``source_type == "curated"``
    in ``src/source_registry.py``) may assert a claim. Any other name could otherwise reach
    ``r.sources``, ``r.source_refs`` and the STIX export."""

    def _actor_with(self, *claims):
        return _package(entities=[{"kind": "threat_actor", "name": "apt29", "claims": list(claims)}])

    def test_registered_curated_sources(self):
        assert source_registry.curated_source_ids() == ("coreideas", "misp_galaxy")
        assert source_registry.is_curated_source("CoreIdeas") and source_registry.is_curated_source("misp_galaxy")
        for name in ("acme_intel", "nvd", "mitre_attck", "misp", "curated_other", "", None):
            assert not source_registry.is_curated_source(name), name

    @pytest.mark.parametrize("src", ["acme_intel", "nvd", "alienvault_otx", "curated_other"])
    def test_importer_rejects_a_claim_from_any_other_source(self, importer, src):
        package = self._actor_with(
            {"p": "uses_technique", "o": "T1566", "id": "c1"}, {"p": "uses_technique", "o": "T1059", "src": src}
        )
        errors, warnings, summary = importer.validate(package)
        assert errors == []
        assert (summary["claims"], summary["claims_skipped"]) == (1, 1)
        assert summary["claims_skipped_by_reason"] == {"source": 1}
        assert any(f"source {src!r} is not a registered curated source" in w for w in warnings), warnings
        (attr,) = importer.build_event(package)["Event"]["Attribute"]
        assert src not in attr["comment"], "a rejected claim never reaches MISP"
        assert _parse_curated_claims(attr["comment"]) == [
            {"p": "uses_technique", "o": "T1566", "src": "coreideas", "id": "c1"}
        ]

    @pytest.mark.parametrize("src", ["coreideas", "CoreIdeas", "misp_galaxy", None])
    def test_importer_accepts_a_registered_curated_source(self, importer, src):
        claim = {"p": "uses_technique", "o": "T1566", "id": "c1"}
        if src is not None:
            claim["src"] = src
        errors, _, summary = importer.validate(self._actor_with(claim))
        assert errors == [] and (summary["claims"], summary["claims_skipped"]) == (1, 0)

    def test_sync_keeps_a_registered_curated_claim_source(self):
        rows = _curated_claim_rows(
            [{"p": "uses_technique", "o": "T1566", "src": "misp_galaxy", "id": "u-1"}],
            "ThreatActor",
            {"name": "apt29"},
            "coreideas",
            "5",
        )
        assert [(r["source"], r["source_refs"]) for r in rows] == [("misp_galaxy", ["misp_galaxy:u-1"])]

    @pytest.mark.parametrize("src", ["acme_intel", "nvd", "Mitre_Attck"])
    def test_sync_records_any_other_claim_source_as_curated_other(self, src, caplog):
        with caplog.at_level(logging.WARNING, logger="run_misp_to_neo4j"):
            rows = _curated_claim_rows(
                [{"p": "uses_technique", "o": "T1566", "src": src, "id": "r-9"}],
                "ThreatActor",
                {"name": "apt29"},
                "coreideas",
                "5",
            )
        assert [(r["source"], r["source_refs"], r["match_type"]) for r in rows] == [
            ("curated_other", ["curated_other:r-9"], "coreideas_curated")
        ]
        assert any("not a registered curated source" in r.getMessage() for r in caplog.records)
        assert not any(src.lower() in r.getMessage().lower() for r in caplog.records), "the name is not logged"


# --------------------------------------------------------------------------- object id formats
class TestClaimIds:
    """Id format fix (2026-10): the importer rejects a claim whose object id is malformed —
    technique ``T1234`` / ``T1234.123``, tool ``S1234``, CVE ``CVE-YYYY-NNNN`` (four or more
    digits). Ids are checked as the sync keys them (trimmed, upper-case)."""

    def _validate(self, importer, predicate, obj, kind="threat_actor"):
        package = _package(entities=[{"kind": kind, "name": "apt29", "claims": [{"p": predicate, "o": obj}]}])
        errors, warnings, summary = importer.validate(package)
        assert errors == []
        return warnings, summary

    @pytest.mark.parametrize(
        "predicate, obj",
        [
            ("uses_technique", "T1566"),
            ("uses_technique", "T1566.001"),
            ("uses_technique", " t1566.001 "),
            ("uses_tool", "S0002"),
            ("uses_tool", "s1234"),
            ("exploits", "CVE-2021-44228"),
            ("exploits", "cve-2021-1234567"),
            ("uses_malware", "Cobalt Strike"),  # a malware name has no id format
        ],
    )
    def test_well_formed_ids_are_imported(self, importer, predicate, obj):
        warnings, summary = self._validate(importer, predicate, obj)
        assert (summary["claims"], summary["claims_skipped"]) == (1, 0), warnings

    @pytest.mark.parametrize(
        "predicate, obj, expected",
        [
            ("uses_technique", "T15", "T1234 or T1234.123"),
            ("uses_technique", "T15660", "T1234 or T1234.123"),
            ("uses_technique", "T1566.1", "T1234 or T1234.123"),
            ("uses_technique", "T1566.0011", "T1234 or T1234.123"),
            ("uses_technique", "TA0001", "T1234 or T1234.123"),
            ("uses_technique", "1566", "T1234 or T1234.123"),
            ("uses_technique", "T１５６６", "T1234 or T1234.123"),  # full-width digits
            ("uses_tool", "S12", "S1234"),
            ("uses_tool", "S00021", "S1234"),
            ("uses_tool", "T1566", "S1234"),
            ("exploits", "CVE-21-1234", "CVE-YYYY-NNNN"),
            ("exploits", "CVE-2021-123", "CVE-YYYY-NNNN"),
            ("exploits", "CVE2021-44228", "CVE-YYYY-NNNN"),
            ("exploits", "2021-44228", "CVE-YYYY-NNNN"),
        ],
    )
    def test_malformed_ids_are_rejected(self, importer, predicate, obj, expected):
        warnings, summary = self._validate(importer, predicate, obj)
        assert (summary["claims"], summary["claims_skipped"]) == (0, 1)
        assert summary["claims_skipped_by_reason"] == {"id": 1}
        assert any(f"id {obj!r} is malformed (expected {expected})" in w for w in warnings), warnings

    def test_malware_claims_are_checked_too(self, importer):
        warnings, summary = self._validate(importer, "implements_technique", "T99", kind="malware")
        assert summary["claims_skipped_by_reason"] == {"id": 1}
        warnings, summary = self._validate(importer, "exploits", "CVE-2017-11882", kind="malware")
        assert summary["claims_skipped"] == 0

    def test_a_malformed_claim_is_not_written_to_misp(self, importer):
        package = _package(
            entities=[
                {
                    "kind": "threat_actor",
                    "name": "apt29",
                    "claims": [{"p": "uses_tool", "o": "S0002", "id": "a"}, {"p": "uses_tool", "o": "S2", "id": "b"}],
                }
            ]
        )
        (attr,) = importer.build_event(package)["Event"]["Attribute"]
        assert [c["o"] for c in _parse_curated_claims(attr["comment"])] == ["S0002"]


# --------------------------------------------------------------------------- --check-graph
GRAPH = {"ThreatActor": {"apt29"}, "Malware": {"emotet"}, "Technique": {"T1566"}, "Tool": set(), "CVE": set()}


def _graph_reader(nodes, calls=None):
    """``run_query`` for ``check_graph`` over ``{label: {key value}}``, answering the lookup as Neo4j
    answers OPTIONAL MATCH on an exact key."""
    pattern = re.compile(r"\((\w+):(\w+) \{(\w+): row\.(\w+)\}\)")

    def run_query(cypher, rows):
        if calls is not None:
            calls.append((cypher, list(rows)))
        (s_label, _sk, s_field), (o_label, _ok, o_field) = [m[1:] for m in pattern.findall(cypher)]
        return [
            {
                "i": row["i"],
                "subject_found": row[s_field] in nodes.get(s_label, ()),
                "object_found": row[o_field] in nodes.get(o_label, ()),
            }
            for row in rows
        ]

    return run_query


class TestCheckGraph:
    """``--check-graph`` (2026-10): read-only, per predicate, the claims whose subject or object is
    not in the graph by the exact name or id the sync matches on."""

    PACKAGE = _package(
        entities=[
            {
                "kind": "threat_actor",
                "name": " APT29 ",
                "claims": [
                    {"p": "uses_technique", "o": "t1566"},  # both ends exist (keys normalised)
                    {"p": "uses_malware", "o": "Emotet"},  # both ends exist
                    {"p": "uses_malware", "o": "ghostware"},  # object missing
                    {"p": "exploits", "o": "CVE-2099-0001"},  # object missing
                    {"p": "uses_tool", "o": "S2"},  # malformed: not checked (not imported)
                ],
            },
            {"kind": "threat_actor", "name": "apt-x", "claims": [{"p": "uses_technique", "o": "T1566"}]},
            {"kind": "malware", "name": "lockbit", "claims": [{"p": "implements_technique", "o": "T1486"}]},
        ]
    )

    def test_report_per_predicate(self, importer):
        calls = []
        report = importer.check_graph(self.PACKAGE, _graph_reader(GRAPH, calls))
        assert (report["claims"], report["attach"], report["do_not_attach"]) == (6, 2, 4)
        by = report["by_predicate"]
        assert by["uses_technique (ThreatActor)"] == {
            "claims": 2,
            "attach": 1,
            "subject_missing": 1,
            "object_missing": 0,
            "missing_subjects": ["apt-x"],
            "missing_objects": [],
        }
        assert by["uses_malware (ThreatActor)"]["missing_objects"] == ["ghostware"]
        assert by["exploits (ThreatActor)"]["missing_objects"] == ["CVE-2099-0001"]
        assert by["implements_technique (Malware)"]["missing_subjects"] == ["lockbit"]
        assert by["implements_technique (Malware)"]["missing_objects"] == ["T1486"]
        assert "uses_tool (ThreatActor)" not in by, "a rejected claim is not checked"
        for cypher, _rows in calls:
            assert not re.search(r"\b(MERGE|CREATE|SET|DELETE|REMOVE)\b", cypher), "the check only reads"

    def test_large_groups_are_looked_up_in_batches(self, importer, monkeypatch):
        monkeypatch.setattr(importer, "CHECK_BATCH", 2)
        claims = [{"p": "uses_technique", "o": f"T{n:04d}"} for n in range(1564, 1569)]
        package = _package(entities=[{"kind": "threat_actor", "name": "apt29", "claims": claims}])
        calls = []
        report = importer.check_graph(package, _graph_reader(GRAPH, calls))
        assert [len(rows) for _cypher, rows in calls] == [2, 2, 1]
        assert report["by_predicate"]["uses_technique (ThreatActor)"]["attach"] == 1, "only T1566 exists"

    def test_main_prints_the_report_and_writes_nothing(self, importer, monkeypatch, tmp_path, capsys):
        driver = MagicMock()
        monkeypatch.setattr(importer, "_neo4j_reader", lambda: (driver, _graph_reader(GRAPH)))
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(self.PACKAGE))
        assert importer.main([str(path), "--check-graph"]) == 0
        out = capsys.readouterr().out
        report = json.loads(out[out.index('{\n  "check_graph"') : out.rindex("}") + 1])["check_graph"]
        assert report["do_not_attach"] == 4
        assert "dry run, nothing written" in out
        driver.close.assert_called_once()

    def test_check_graph_and_push_are_exclusive(self, importer, tmp_path):
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(_package()))
        with pytest.raises(SystemExit):
            importer.main([str(path), "--check-graph", "--push"])

    def test_without_a_password_nothing_is_checked(self, importer, monkeypatch, tmp_path, capsys):
        monkeypatch.delenv("NEO4J_PASSWORD", raising=False)
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(_package()))
        assert importer.main([str(path), "--check-graph"]) == 2
        assert "NEO4J_PASSWORD" in capsys.readouterr().err


# --------------------------------------------------------------------------- --push
def _fake_misp(monkeypatch, created):
    """A MISP client for ``--push`` that finds no event of the package's name and answers ``add_event``
    with ``created``. Only ``PyMISP`` is replaced: the real ``MISPEvent`` builds the event that is sent.

    ``tests/test_graphql_api.py`` stubs ``pymisp`` with MagicMock when nothing imported it before, as in
    the full suite. A stubbed ``from_dict`` leaves the dict as it is and the test would pass on the bug,
    so the stubs are taken out for this test (monkeypatch puts them back afterwards)."""
    for name in [n for n, m in sys.modules.items() if n.split(".")[0] == "pymisp" and isinstance(m, MagicMock)]:
        monkeypatch.delitem(sys.modules, name)
    pymisp = importlib.import_module("pymisp")
    client = MagicMock()
    client.search_index.return_value = []
    client.add_event.return_value = created
    monkeypatch.setattr(pymisp, "PyMISP", MagicMock(return_value=client))
    monkeypatch.setenv("MISP_URL", "https://misp.example.invalid")
    monkeypatch.setenv("MISP_API_KEY", "test-key-curated-packages")
    return client


class TestPush:
    """``--push`` (2026-10): one MISP event per package. ``MISPEvent.from_dict`` empties the dict it is
    given, and the report after the create read that dict: the first real push created its event and
    then exited 1 on ``KeyError: 'Attribute'``."""

    def test_push_reports_the_created_event(self, importer, monkeypatch, tmp_path, capsys):
        client = _fake_misp(monkeypatch, {"Event": {"id": "123"}})
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(_package()))
        assert importer.main([str(path), "--push"]) == 0
        out = capsys.readouterr().out
        assert "created MISP event 123 '2026-10-20_EdgeGuard_CoreIdeas_package' with 2 attributes" in out
        client.search_index.assert_called_once_with(eventinfo="2026-10-20_EdgeGuard_CoreIdeas_package", pythonify=False)
        (sent,), _kwargs = client.add_event.call_args
        assert sent.info == "2026-10-20_EdgeGuard_CoreIdeas_package"
        assert [(a.type, a.value) for a in sent.attributes] == [("threat-actor", "apt29"), ("malware-type", "lockbit")]
        assert [t.name for t in sent.tags] == ["EdgeGuard", "source:CoreIdeas", "tlp:amber"]

    def test_a_refused_event_returns_1(self, importer, monkeypatch, tmp_path, capsys):
        # PyMISP's answer to a 4xx response, here MISP's answer to a key without the right to add events
        message = "You do not have permission to use this functionality."
        refusal = {"errors": (403, {"name": message, "message": message, "url": "/events/add"})}
        _fake_misp(monkeypatch, refusal)
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(_package()))
        assert importer.main([str(path), "--push"]) == 1
        out, err = capsys.readouterr()
        assert "MISP refused the event" in err and message in err
        assert "created MISP event" not in out

    @pytest.mark.parametrize(
        "edgeguard, alias, expected",
        [
            (None, "false", False),  # the alias, read when EDGEGUARD_SSL_VERIFY is unset or blank
            ("", "0", False),
            ("off", None, False),
            ("1", None, True),
            ("ture", None, True),  # unrecognised: verification stays on
            ("false ", None, True),  # a non-breaking space is not trimmed: unrecognised
            (None, None, True),
        ],
    )
    def test_push_reads_tls_verification_by_the_shared_rule(
        self, importer, monkeypatch, tmp_path, edgeguard, alias, expected
    ):
        _fake_misp(monkeypatch, {"Event": {"id": "125"}})
        for name, value in (("EDGEGUARD_SSL_VERIFY", edgeguard), ("SSL_VERIFY", alias)):
            if value is None:
                monkeypatch.delenv(name, raising=False)
            else:
                monkeypatch.setenv(name, value)
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(_package()))
        assert importer.main([str(path), "--push"]) == 0
        assert importlib.import_module("pymisp").PyMISP.call_args.kwargs["ssl"] is expected

    def test_an_event_of_the_same_name_is_not_created_again(self, importer, monkeypatch, tmp_path, capsys):
        client = _fake_misp(monkeypatch, {"Event": {"id": "124"}})
        client.search_index.return_value = [{"id": "123", "info": "2026-10-20_EdgeGuard_CoreIdeas_package"}]
        path = tmp_path / "pkg.json"
        path.write_text(json.dumps(_package()))
        assert importer.main([str(path), "--push"]) == 1
        assert "already exists" in capsys.readouterr().err
        client.add_event.assert_not_called()
