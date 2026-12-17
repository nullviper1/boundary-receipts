"""Publish the versioned contracts and validate the checked-in example with Draft 2020-12."""

import argparse
import json
from pathlib import Path

import jsonschema_rs

from app.auth import Challenge, Grant, Intent, Revoke
from engine.model import Bundle, Signed, Trust
from engine.verify import Report


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--check", action="store_true")
    check = cli.parse_args().check
    for name, model in {
        "evidence": Bundle,
        "trust": Trust,
        "report": Report,
        "intent": Intent,
        "challenge": Challenge,
        "proof": Signed[Challenge],
        "grant": Grant,
        "revoke": Revoke,
    }.items():
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            **model.model_json_schema(),
        }
        target = Path("schemas") / f"{name}.json"
        data = json.dumps(schema, indent=2, sort_keys=True) + "\n"
        if not check:
            target.parent.mkdir(exist_ok=True)
            target.write_text(data, encoding="utf8", newline="\n")
        if target.read_text(encoding="utf8") != data:
            raise ValueError("schema drift: " + name)
        validator = jsonschema_rs.Draft202012Validator(schema)
        if name in {"evidence", "trust", "report"}:
            validator.validate(json.loads((Path("examples") / f"{name}.json").read_bytes()))
    print("Verified 8 wire schemas")


if __name__ == "__main__":
    main()
