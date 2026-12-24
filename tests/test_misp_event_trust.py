"""Whose MISP events the sync reads, and which attributes other organisations on the MISP can read (2026-12-24)."""

import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from misp_fakes import FakeMisp

import run_misp_to_neo4j as rm
import source_trust
from collectors import misp_writer
from collectors.misp_writer import MISPWriter

OURS = {"id": "1", "name": "Collectors", "uuid": "11111111-1111-4111-8111-111111111111"}
OTHER = {"id": "7", "name": "Someone else", "uuid": "77777777-7777-4777-8777-777777777777"}


def _event(event_id, info, creator):
    row = {"id": str(event_id), "info": info, "timestamp": "1700000000", "Org": OURS}
    return {**row, "Orgc": creator} if creator else row


EVENTS = [
    _event(1, "EdgeGuard-alienvault_otx-2026-12-01", OURS),
    _event(2, "EdgeGuard-cisa_ics-2026-12-01-reports", OURS),
    _event(3, "EdgeGuard-curated-example", OURS),
    _event(4, "IOCs for EdgeGuard review", OTHER),
    _event(5, "EdgeGuard-nvd-2026-12-01", OTHER),
    _event(6, "EdgeGuard-nvd-2026-12-02", None),
    _event(7, "Something else", OURS),
]


class _Session:
    """A MISP that answers its event index, or, without *index*, only ``/events/restSearch``."""

    def __init__(self, index):
        self.index = index

    def _answer(self, status, body):
        return SimpleNamespace(status_code=status, json=lambda: body, text="")

    def get(self, url, params=None, **_kw):
        return self._answer(200, EVENTS) if self.index else self._answer(404, {})

    def post(self, url, json=None, **_kw):
        return self._answer(200, {"response": [{"Event": e} for e in EVENTS]})


def _allow(monkeypatch, uuids="", names=""):
    monkeypatch.setenv("EDGEGUARD_TRUSTED_MISP_ORG_UUIDS", uuids)
    monkeypatch.setenv("EDGEGUARD_TRUSTED_MISP_ORG_NAMES", names)
    # source_trust reads the lists once, at import; set on the module, they are put back after the test.
    for name, read in (("UUIDS", source_trust._parse_csv_env_uuids), ("NAMES", source_trust._parse_csv_env_names)):
        monkeypatch.setattr(source_trust, f"_TRUSTED_CREATOR_ORG_{name}", read(f"EDGEGUARD_TRUSTED_MISP_ORG_{name}"))


def _listed(monkeypatch, index, uuids="", names=""):
    _allow(monkeypatch, uuids, names)

    def no_pymisp(*_args, **_kw):
        raise RuntimeError("no PyMISP here")

    monkeypatch.setitem(__import__("sys").modules, "pymisp", SimpleNamespace(PyMISP=no_pymisp))
    sync = rm.MISPToNeo4jSync(neo4j_client=MagicMock())
    sync.session, sync.misp_url = _Session(index), "https://misp.test"
    return sync, [e["id"] for e in sync.fetch_edgeguard_events()]


@pytest.mark.parametrize("index", [True, False], ids=["index", "fallback"])
@pytest.mark.parametrize("allowlist", [{"uuids": OURS["uuid"]}, {"names": "collectors"}], ids=["uuid", "name"])
def test_an_event_of_another_organisation_is_not_read(monkeypatch, caplog, index, allowlist):
    with caplog.at_level(logging.WARNING):
        sync, listed = _listed(monkeypatch, index, **allowlist)
    assert listed == ["1", "2", "3"]
    assert sync.stats["events_untrusted_creator"] == 3
    line = next(r.getMessage() for r in caplog.records if "creator organisation" in r.getMessage())
    assert "3 of 6" in line and "event ids: 4, 5, 6" in line
    assert "review" not in line and OTHER["name"] not in line, (
        "the title and the organisation are the other side's text"
    )
    sync.fetch_edgeguard_events()
    assert sync.stats["events_untrusted_creator"] == 3, "a second listing of the run counts no event twice"


@pytest.mark.parametrize("index", [True, False], ids=["index", "fallback"])
def test_without_an_allowlist_every_edgeguard_event_is_read(monkeypatch, index):
    sync, listed = _listed(monkeypatch, index)
    assert listed == ["1", "2", "3", "4", "5", "6"] and sync.stats["events_untrusted_creator"] == 0


def test_the_left_out_events_are_a_metric():
    from prometheus_client import REGISTRY

    from metrics_server import record_sync_event_accounting

    for count in (3, 0):
        record_sync_event_accounting(5, 5, 0, events_untrusted_creator=count)
        assert REGISTRY.get_sample_value("edgeguard_sync_events_untrusted_creator") == count


# -- the collectors follow the same list ------------------------------------------------------------------------------

DAY = "2026-12-01"
TITLE = f"EdgeGuard-urlhaus-{DAY}"
TAG = MISPWriter.SOURCE_TAGS["urlhaus"]


@pytest.fixture
def writing(monkeypatch, tmp_path):
    monkeypatch.setenv("EDGEGUARD_MISP_BATCH_THROTTLE_SEC", "0")
    monkeypatch.setenv("EDGEGUARD_MISP_EVENT_LOCK_PATH", str(tmp_path / "event.lock"))
    monkeypatch.setattr(misp_writer, "_event_date", lambda: DAY)
    monkeypatch.setattr(misp_writer, "MISP_PREFETCH_EXISTING_ATTRS", True)
    monkeypatch.setattr(misp_writer, "MISP_CROSS_EVENT_DEDUP", True)


def _held(value, event_id):
    row = {"id": event_id, "uuid": f"u-{event_id}", "event_id": event_id, "type": "domain", "value": value}
    return {**row, "timestamp": "1", "Tag": [{"name": TAG}]}


def _misp(*held, titles):
    """A MISP whose events, in the order of *held*, have the given titles; all of them another organisation's."""
    misp = FakeMisp(held)
    misp.own_org = OURS
    misp.events = dict(titles)
    misp.creators = {event_id: OTHER for event_id in titles}
    return misp


def _push(misp, *values):
    writer = MISPWriter(url="https://misp.test", api_key="k", verify_ssl=False)
    writer.session = misp
    items = [{"indicator_type": "domain", "value": v, "tag": "urlhaus", "zone": ["global"]} for v in values]
    return writer.push_items(items)


def _read_by_the_sync(monkeypatch, misp):
    """The values of the events the sync would read."""
    rows = [_event(i, info, misp.creators.get(i, OURS)) for i, info in misp.events.items()]
    listed = {str(e["id"]) for e in rows if rm.is_attribute_creator_trusted(e)[0]}
    return sorted(a["value"] for a in misp.attributes if a["event_id"] in listed)


@pytest.mark.parametrize("allowlist", [{"uuids": OURS["uuid"]}, {}], ids=["list", "no list"])
def test_a_value_only_another_organisation_holds_is_pushed(monkeypatch, writing, allowlist):
    """With a list, the sync does not read that event: the value would be nowhere in the graph."""
    _allow(monkeypatch, **allowlist)
    misp = _misp(_held("held.example", "7"), titles={"7": "EdgeGuard-urlhaus-2026-11-30"})
    assert _push(misp, "held.example", "new.example") == ((2, 0) if allowlist else (1, 0))
    assert _read_by_the_sync(monkeypatch, misp) == ["held.example", "new.example"] or not allowlist
    assert _push(misp, "held.example", "new.example") == (0, 0), "our own copies count as stored"


@pytest.mark.parametrize("allowlist", [{"uuids": OURS["uuid"]}, {}], ids=["list", "no list"])
def test_an_event_of_our_title_that_another_organisation_created_is_not_used(monkeypatch, writing, caplog, allowlist):
    _allow(monkeypatch, **allowlist)
    misp = _misp(titles={"7": TITLE})
    with caplog.at_level(logging.WARNING):
        assert _push(misp, "new.example") == (1, 0)
    (stored,) = misp.attributes
    if allowlist:
        assert stored["event_id"] != "7" and misp.events[stored["event_id"]] == TITLE
        assert _read_by_the_sync(monkeypatch, misp) == ["new.example"]
        assert any("MISP event 7 has the title" in r.getMessage() for r in caplog.records)
    else:
        assert stored["event_id"] == "7"


def test_the_size_of_the_other_organisations_event_is_not_ours(monkeypatch):
    rows = [
        {"Event": {"id": "7", "info": TITLE, "attribute_count": "20000", "Orgc": OTHER}},
        {"Event": {"id": "8", "info": TITLE, "attribute_count": "3", "Orgc": OURS}},
    ]
    count = misp_writer._event_attribute_count_from_restsearch_rows
    assert count(rows, TITLE) == 20000
    _allow(monkeypatch, uuids=OURS["uuid"])
    assert count(rows, TITLE) == 3 and misp_writer._event_id_exact_from_restsearch_rows(rows, TITLE) == "8"


def test_the_source_index_leaves_out_other_organisations_copies(monkeypatch, writing):
    held = [_held("a.example", "7"), _held("b.example", "8")]
    misp = _misp(*held, titles={"7": TITLE, "8": TITLE})
    del misp.creators["8"]
    writer = MISPWriter(url="https://misp.test", api_key="k", verify_ssl=False)
    writer.session = misp
    asked = (TAG, "domain")
    assert set(writer.index_source_attributes(*asked)) == {"A.EXAMPLE", "B.EXAMPLE"}
    _allow(monkeypatch, uuids=OURS["uuid"])
    assert set(writer.index_source_attributes(*asked)) == {"B.EXAMPLE"}
    assert writer.existing_values(*asked, ["a.example", "b.example"]) == {"B.EXAMPLE"}


def test_a_writer_whose_organisation_is_unknown_counts_every_copy(monkeypatch, writing, caplog):
    _allow(monkeypatch, uuids=OURS["uuid"])
    misp = _misp(_held("held.example", "7"), titles={"7": "EdgeGuard-urlhaus-2026-11-30"})
    monkeypatch.setattr(misp, "get", lambda url, **kw: SimpleNamespace(status_code=403, json=lambda: {}, text=""))
    with caplog.at_level(logging.WARNING):
        assert _push(misp, "held.example") == (0, 0)
    assert any("did not name the writer's organisation" in r.getMessage() for r in caplog.records)


# -- the attributes ---------------------------------------------------------------------------------------------------


def _pushed(items):
    """The attributes ``MISPWriter`` sends for *items*, by value."""
    writer = MISPWriter(url="https://misp.test", api_key="k", verify_ssl=False)
    sent = []

    def post(url, json=None, **_kw):
        sent.extend(json["Attribute"])
        body = {"Event": {"id": "1", "Attribute": json["Attribute"]}}
        return SimpleNamespace(status_code=200, json=lambda: body, text="")

    writer.session = SimpleNamespace(post=post)
    built = [writer.create_attribute(i) if "value" in i else writer.create_malware_attribute(i) for i in items]
    assert writer._push_batch("1", built) == (len(items), 0)
    return {a["value"]: a for a in sent}


LEVELS = [("white", 0), ("clear", 0), ("green", 0), ("amber", 1), ("amber+strict", 1), ("red", 1)]


@pytest.mark.parametrize("level, restricted", LEVELS)
def test_an_edit_that_makes_an_attribute_restricted_closes_it(writing, level, restricted):
    misp = FakeMisp([_held("a.example", "7")])
    writer = MISPWriter(url="https://misp.test", api_key="k", verify_ssl=False)
    writer.session = misp
    before = {"name": "tlp:amber" if level == "red" else "tlp:red", "deleted": True}
    changes = {"comment": "new", "Tag": [{"name": f"tlp:{level}"}, before]}
    assert writer.update_attribute("u-7", changes) is True
    assert misp.by_value("a.example").get("distribution") == (0 if restricted else None)
    assert "distribution" not in changes, "the caller's changes stay as they were"


def test_an_edit_whose_answer_does_not_show_the_distribution_is_not_confirmed():
    stored = {"Tag": [{"name": "tlp:red"}], "distribution": "5"}
    changes = {"Tag": [{"name": "tlp:red"}], "distribution": 0}
    assert misp_writer._edit_confirmed(stored, changes, None) is False
    assert misp_writer._edit_confirmed({**stored, "distribution": "0"}, changes, None) is True


@pytest.mark.parametrize("level, restricted", LEVELS)
def test_a_restricted_attribute_stays_in_our_organisation(level, restricted):
    sent = _pushed(
        [
            {"indicator_type": "domain", "value": "a.example", "source": ["alienvault_otx"], "pulse_tlp": level},
            {"indicator_type": "domain", "value": "b.example", "source": ["alienvault_otx"], "pulse_tlp": "white"},
            {"name": "ExampleWare", "source": ["alienvault_otx"], "tlp": level},
        ]
    )
    assert {"name": f"tlp:{level}"} in sent["a.example"]["Tag"]
    assert "distribution" not in sent["b.example"], "the event's distribution holds"
    for value in ("a.example", "ExampleWare"):
        assert sent[value].get("distribution") == (0 if restricted else None), value
