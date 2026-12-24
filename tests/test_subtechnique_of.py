"""Pins of ``(Technique)-[:SUBTECHNIQUE_OF]->(Technique)``.

MITRE writes the sub-technique hierarchy into the dotted id (``T1021.006`` under ``T1021``), the same claim as its STIX
``subtechnique-of`` relationship, so the link is derived from the id with ``match_type='mitre_explicit'`` at 1.0, within
one ``attack_domain``. 2026-12-23: written by the link compiler (kind K2, ``link_kinds.K2_SPEC``) from the
sub-technique's own ``mitre_attck`` records; the live half is in ``test_link_kinds_attack_neo4j.py``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import graph_shape_checks  # noqa: E402
import link_compiler as lc  # noqa: E402
import link_kinds  # noqa: E402

_BUILD_REL = _SRC / "build_relationships.py"
_ACCEPT = _SRC.parent / "scripts" / "verify_fresh_baseline.py"
GENERATOR = link_kinds.K2_SUBTECHNIQUE


class TestSubtechniqueOfGenerator:
    def test_it_starts_at_dotted_ids_only(self):
        assert GENERATOR.starts == 'MATCH (n:Technique) WHERE n.mitre_id CONTAINS "." RETURN n'
        assert 'n.mitre_id CONTAINS "."' in GENERATOR.body, "a visited technique without a dot states nothing either"

    def test_it_derives_the_parent_from_the_id_within_one_domain(self):
        assert 'MATCH (e:Technique {mitre_id: split(n.mitre_id, ".")[0]})' in GENERATOR.body
        assert 'coalesce(e.attack_domain, "enterprise") = coalesce(n.attack_domain, "enterprise")' in GENERATOR.body

    def test_the_parent_id_is_not_translated(self):
        """The successor of a revoked parent is not the parent of its revoked sub-technique."""
        assert "$revoked" not in lc.compile_statement(link_kinds.K2_SPEC)
        assert link_kinds.K2_SPEC.params == () and link_kinds.K2_SPEC.read_params is None

    def test_it_is_explicit_at_full_confidence(self):
        assert 'label: "mitre_explicit", conf: 1.0' in GENERATOR.body


class TestBuildSteps:
    def test_the_build_writes_no_such_link_of_its_own(self):
        text = _BUILD_REL.read_text()
        assert "SUBTECHNIQUE_OF]" not in text and "_q1b_" not in text
        assert re.search(r"\[LINK\] 1/20 and 1b/20 .*link compiler", text), "the banner says who writes it"

    def test_the_step_total_is_twenty(self):
        text = _BUILD_REL.read_text()
        banners = re.findall(r"\[LINK\] (\w+)/(\d+) ", text)
        assert {t for _, t in banners} == {"20"} and len(banners) == 10, (
            "one line for 1 and 1b, 2b and 2c, 3a and 3b, 5, 5b, 6 and 6b, 7a to 7d, 9 and 9b"
        )
        assert 'failures=%d/%d "' in text, "the summary counts the compiled kinds"


class TestAcceptanceScript:
    def test_relationship_type_is_policed_and_checked(self):
        script = _ACCEPT.read_text()
        assert '    "SUBTECHNIQUE_OF",\n' in script
        assert 'rep.add("subtechnique_of_complete"' in script
        assert "SUBTECHNIQUE_OF_COMPLETE_QUERY" in script

    def test_the_check_judges_what_the_generator_links(self):
        query = graph_shape_checks.SUBTECHNIQUE_OF_COMPLETE_QUERY
        assert "NOT EXISTS { (s)-[:SUBTECHNIQUE_OF]->(p) }" in query
        assert "source_id: 'mitre_attck'" in query, "a sub-technique ATT&CK did not deliver states no parent"
