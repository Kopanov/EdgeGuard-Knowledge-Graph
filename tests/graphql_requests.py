"""Requests for every field of the GraphQL ``Query`` type, built from the schema, so that a field or a filter added
later is asked too."""

from __future__ import annotations

from typing import Any, Dict, List

from graphql import GraphQLInputObjectType, GraphQLNonNull, is_required_argument

# The fields whose statements come from ``report_queries``: with gates and page bounds of their own.
REPORT_FIELDS = frozenset({"threatReports", "vulnerabilityAdvisories", "threatReport", "vulnerabilityAdvisory"})

_TEXTS = {
    "cveId": "CVE-2024-0001",
    "recordRef": "alienvault_otx:" + "a" * 24,
    "publishedSince": "2026-01-01",
    "publishedUntil": "2026-12-01",
    "countryCode": "BG",
}


def _literal(name: str, argument: Any, numbers: Dict[str, int]) -> str:
    """A value for *argument*, away from a boolean's default so that the branch behind it runs."""
    kind = argument.type.of_type if isinstance(argument.type, GraphQLNonNull) else argument.type
    if isinstance(kind, GraphQLInputObjectType):
        return (
            "{" + ", ".join(f"{field}: {_literal(field, spec, numbers)}" for field, spec in kind.fields.items()) + "}"
        )
    if kind.name == "String":
        return '"' + _TEXTS.get(name, "energy") + '"'
    if kind.name == "Boolean":
        return "false" if argument.default_value is True else "true"
    return str(numbers.get(name, 1))


def graphql_requests(schema: Any, **numbers: int) -> Dict[str, List[str]]:
    """``{field: [the request with its required arguments only, the request with every argument and filter]}`` of the
    strawberry *schema*. *numbers* gives the value of a number by its name (``limit=3``), 1 otherwise."""
    requests = {}
    for name, field in schema._schema.query_type.fields.items():
        given = {arg: _literal(arg, spec, numbers) for arg, spec in field.args.items()}
        required = {arg: text for arg, text in given.items() if is_required_argument(field.args[arg])}
        requests[name] = [
            f"{{ {name}{'(' + ', '.join(f'{arg}: {text}' for arg, text in args.items()) + ')' if args else ''} "
            "{ __typename } }"
            for args in (required, given)
        ]
    return requests
