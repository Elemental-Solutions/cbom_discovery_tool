"""Checks cbom.json against the official CycloneDX 1.6 JSON schema (tool/schema/), offline."""

import os

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from .common import read_json

SCHEMA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "schema")


def errors(bom, limit=10):
    main = read_json(os.path.join(SCHEMA, "bom-1.6.schema.json"))
    registry = Registry()
    for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
        resource = Resource.from_contents(read_json(os.path.join(SCHEMA, name)))
        registry = registry.with_resource("http://cyclonedx.org/schema/" + name, resource)
    found = Draft7Validator(main, registry=registry).iter_errors(bom)
    return [f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message[:200]}" for e, _ in zip(found, range(limit))]
