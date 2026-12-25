"""The client can write every node label and relationship type of the ResilMesh data model.

``fixtures/resilmesh_model_names.json`` holds the names of the model's two tables (nodes and relationships), names
only. When the model gets a new name, add it there and to ``_ALLOWED_NODE_LABELS`` in ``src/neo4j_client.py``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from neo4j_client import _validate_label, _validate_rel_type

_MODEL = json.loads((Path(__file__).parent / "fixtures" / "resilmesh_model_names.json").read_text())


@pytest.mark.parametrize("label", _MODEL["node_labels"])
def test_a_node_label_of_the_model_is_accepted(label):
    """A label outside the allow-list makes every write of that node raise."""
    assert _validate_label(label) == label


@pytest.mark.parametrize("rel_type", _MODEL["relationship_types"])
def test_a_relationship_type_of_the_model_is_accepted(rel_type):
    """A type the injection guard refuses makes every write of that link raise."""
    assert _validate_rel_type(rel_type) == rel_type
