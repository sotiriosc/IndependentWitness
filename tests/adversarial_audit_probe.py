"""Run bounded synthetic compatibility, fidelity, and independent-oracle audit checks."""

import argparse
from hashlib import sha256
import hmac
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from decision_history import DecisionHistory, HistoricalPolicy, History, ReplayError
from input_validation import Source, validate_event
from state_validation import Account, InitialState


ROOT = Path(__file__).resolve().parents[1]
INPUT_DOMAIN = b"IndependentWitness/input-validation/v1/"


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def policy():
    sources = {
        identity: Source(role, sha256(f"synthetic-audit:{identity}".encode()).digest(), identity)
        for identity, role in (
            ("a-debit", "sender"), ("a-credit", "receiver"), ("b-debit", "sender"),
            ("b-credit", "receiver"), ("settler", "settlement"),
        )
    }
    initial = InitialState((
        Account("A", "USD", 100, "a-debit", "a-credit"),
        Account("B", "USD", 20, "b-debit", "b-credit"),
    ), ("settler",))
    return HistoricalPolicy(initial, sources)


def originals(event, parties, amount, before, configuration):
    debit, credit = parties
    common = {"version": 1, "event_id": event, "sender": debit, "receiver": credit,
              "amount_cents": amount, "currency": "USD"}
    sender = {**common, "role": "sender", "source_id": f"{debit.lower()}-debit",
              "dependencies": {}, "authorized": True, "balance_before": before[debit],
              "balance_after": before[debit] - amount}
    receiver = {**common, "role": "receiver", "source_id": f"{credit.lower()}-credit",
                "dependencies": {}, "balance_before": before[credit],
                "balance_after": before[credit] + amount}
    settlement = {**common, "role": "settlement", "source_id": "settler", "executed": True,
                  "dependencies": {
                      claim["role"]: sha256(INPUT_DOMAIN + b"claim-digest\0" + canonical(claim)).hexdigest()
                      for claim in (sender, receiver)
                  }}
    return tuple(canonical({
        "claim": claim,
        "tag": hmac.digest(configuration.sources[claim["source_id"]].key,
                           INPUT_DOMAIN + b"claim-auth\0" + canonical(claim), "sha256").hex(),
    }) for claim in (sender, receiver, settlement))


def balance_oracle(directory):
    configuration = policy()
    store = DecisionHistory.create(directory / "oracle.sqlite", configuration)
    oracle = {"A": 100, "B": 20}
    differences = []
    transfers = (("A", "B", 1), ("B", "A", 2), ("A", "B", 9), ("B", "A", 7),
                 ("A", "B", 11), ("A", "B", 21), ("B", "A", 12), ("A", "B", 79))
    for sequence, (debit, credit, amount) in enumerate(transfers, 1):
        event = f"audit-{sequence}"
        incoming = originals(event, (debit, credit), amount, oracle, configuration)
        oracle[debit] -= amount
        oracle[credit] += amount
        entry = store.submit(event, incoming, configuration)
        result = entry.read()
        if result["decision"]["status"] != "accepted" or result["resulting_balances"] != oracle:
            differences.append({"sequence": sequence, "expected": dict(oracle),
                                "status": result["decision"]["status"],
                                "actual": result["resulting_balances"]})
    replay = store.replay(configuration, expected=entry.reference)
    return {"checked_transfers": len(transfers), "expected_final_balances": oracle,
            "replayed_final_balances": dict(replay.state.balances), "replay_verified": True,
            "differences": differences}


def fidelity(directory):
    configuration = policy()
    store = DecisionHistory.create(directory / "fidelity.sqlite", configuration)
    inputs = (b"\xff", b'{"claim":1,"claim":2}', b"\xff")
    entry = store.submit("audit-fidelity", inputs, configuration)
    result = entry.read()
    return {
        "expected_hex": [raw.hex() for raw in inputs], "stored_hex": result["original_inputs_hex"],
        "structural_findings": [finding["structural"] for finding in result["validation"]["inputs"]],
        "status": result["decision"]["status"],
    }


def serialization_control():
    configuration = policy()
    evidence = originals("audit-canonical", ("A", "B"), 1, {"A": 100, "B": 20}, configuration)
    formatted = (json.dumps(json.loads(evidence[0]), indent=2) + "\n").encode()
    result = validate_event("audit-canonical", (formatted, *evidence), configuration.registry)
    assert result.classification == "corroborated_under_configured_assumptions"
    assert result.inputs[1].duplicate and result.inputs[0].original == formatted
    return {"independently_signed_and_accepted": True, "formatting_variant_deduplicated": True,
            "formatting_variant_preserved": True}


def parser_compatibility(directory):
    configuration = policy()
    store = DecisionHistory.create(directory / "compatibility.sqlite", configuration)
    original = b'{"number":' + b"7" * 700 + b"}"
    saved_limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(4300)
        entry = store.submit("audit-compatibility", (original,), configuration)
        initial = entry.read()["validation"]
        assert store.replay(configuration, expected=entry.reference).reference == entry.reference
        sys.set_int_max_str_digits(640)
        strict = validate_event("audit-compatibility", (original,), configuration.registry)
        assert store.verify_structure(entry.reference).reference == entry.reference
        try:
            store.replay(configuration, expected=entry.reference)
        except ReplayError as exc:
            result = str(exc)
        else:
            raise AssertionError("expected replay to expose diagnostic drift")
        assert store.verify_structure(entry.reference).reference == entry.reference
        return {"digit_limits": [4300, 640], "structural_pin_verified": True,
                "classification_before": initial["classification"],
                "classification_after": strict.classification, "detail_before": initial["inputs"][0]["detail"],
                "detail_after": strict.inputs[0].detail, "semantic_result": result}
    finally:
        sys.set_int_max_str_digits(saved_limit)


def scan_work(directory):
    configuration = policy()
    measurements = []
    for size in (16, 64, 128):
        store = DecisionHistory.create(directory / f"scan-{size}.sqlite", configuration)
        inspected = 0
        real_add = History.add

        def count(history, entry):
            nonlocal inspected
            inspected += 1
            return real_add(history, entry)

        start = perf_counter()
        with patch.object(History, "add", count):
            for sequence in range(size):
                store.submit(f"audit-{sequence}", (b"{}",), configuration)
        assert inspected == size * (size + 1) // 2
        measurements.append({"submissions": size, "preexisting_rows_rechecked": inspected - size,
                             "elapsed_seconds": round(perf_counter() - start, 4)})
    return measurements


def copied_negative_control(probe, filename, old, new, diagnostic):
    with TemporaryDirectory(prefix="iw-audit-control-") as temporary:
        root = Path(temporary)
        for module in ROOT.glob("*.py"):
            shutil.copyfile(module, root / module.name)
        (root / "tests").mkdir()
        script = root / "tests" / Path(__file__).name
        shutil.copyfile(__file__, script)
        target = root / filename
        original = target.read_text(encoding="utf-8")
        assert original.count(old) == 1
        target.write_text(original.replace(old, new), encoding="utf-8")
        run = subprocess.run(
            [sys.executable, "-c",
             "import runpy, sys; script = sys.argv.pop(1); runpy.run_path(script, run_name='__main__')",
             str(script), "--probe", probe],
            cwd=root, capture_output=True, text=True, timeout=15, check=False,
        )
        assert run.returncode == 1 and diagnostic in run.stderr, run.stderr
        return {"ordinary_check_failed": True, "exit_code": run.returncode,
                "observations": json.loads(run.stdout)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", choices=("all", "oracle", "fidelity"), default="all")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="iw-audit-") as temporary:
        root = Path(temporary)
        if args.probe == "oracle":
            result = balance_oracle(root)
            print(json.dumps(result), flush=True)
            assert not result["differences"], "independent balance oracle disagreed"
            return
        if args.probe == "fidelity":
            result = fidelity(root)
            print(json.dumps(result), flush=True)
            assert result["stored_hex"] == result["expected_hex"], "exact original sequence differed"
            return
        independent = balance_oracle(root)
        lossless = fidelity(root)
        assert not independent["differences"]
        assert lossless["stored_hex"] == lossless["expected_hex"]
        print(json.dumps({
            "independent_balance_oracle": independent,
            "malformed_and_duplicate_originals": lossless,
            "canonical_serialization": serialization_control(),
            "parser_compatibility": parser_compatibility(root),
            "bounded_scan_work": scan_work(root),
            "common_mode_negative_control": copied_negative_control(
                "oracle", "state_validation.py", '    amount = sender["amount_cents"]\n',
                '    amount = sender["amount_cents"]\n'
                '    if amount == 1:\n        raise TransferRejected("audit control rejects one cent")\n',
                "independent balance oracle disagreed",
            ),
            "original_byte_fidelity_negative_control": copied_negative_control(
                "fidelity", "decision_history.py", "[raw.hex() for raw in originals]",
                "[raw.hex() for raw in dict.fromkeys(originals)]", "exact original sequence differed",
            ),
        }, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
