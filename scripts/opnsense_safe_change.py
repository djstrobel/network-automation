#!/usr/bin/env python3
"""Apply OPNsense firewall rule changes safely: dry run by default, savepoint with
automatic rollback, health check, and explicit confirmation before anything is kept.

How a change is applied (--apply):
  1. Every change in the change file is checked against the live firewall first. A rule
     whose fields no longer match the "expect" block (someone edited it since the change
     was written) is skipped, never touched. Changes that are already in place are no-ops.
  2. OPNsense takes a savepoint, the changes are made and applied. From this moment the
     firewall rolls itself back after 60 s unless the savepoint is cancelled.
  3. The script checks it can still reach the API (and --health-url, if given).
  4. You confirm within --confirm-timeout seconds (default 45, inside the 60 s window).
     "y" keeps the change. Anything else, no answer, or a failed health check reverts it.
     With --yes the change is kept when the health checks pass (for pipelines).
  A failure while making the changes reverts to the savepoint immediately.

Change file (JSON):
  {"description": "Retire the legacy VPN rules",
   "changes": [
     {"action": "disable", "uuid": "...", "expect": {"description": "Legacy VPN IKE"}},
     {"action": "delete",  "uuid": "...", "expect": {"description": "Legacy VPN ESP", "sequence": "151"}},
     {"action": "enable",  "description": "LAB TEST - safe to delete"},
     {"action": "add", "rule": {"description": "Allow DNS to resolver", "interface": "lan", ...}}]}
  "add" is skipped when a rule with the same description already exists.
  A rule can be named by "uuid" or by its exact "description"; a description must match
  exactly one rule, otherwise nothing is changed. Use --find to look rules up.

Credentials come from the environment, never from arguments:
  OPNSENSE_URL, OPNSENSE_API_KEY, OPNSENSE_API_SECRET   (System > Access > Users > API keys)

Usage:
  opnsense_safe_change.py --find "LAB TEST"              # list matching rules (uuid, state, ...)
  opnsense_safe_change.py changes.json                    # dry run: show what would change
  opnsense_safe_change.py changes.json --apply            # apply, then confirm or roll back
  opnsense_safe_change.py changes.json --apply --yes --health-url https://192.0.2.80/health

Exit codes: 0 done (or nothing to do), 1 error, 2 rolled back.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import select
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

ACTIONS = ("disable", "enable", "delete", "add")
ROLLBACK_WINDOW = 60  # seconds OPNsense waits before reverting an unconfirmed savepoint


class ApiError(Exception):
    pass


class Api:
    """Minimal OPNsense API client (standard library only)."""

    def __init__(self, url: str, key: str, secret: str, ca_file: str | None = None, insecure: bool = False):
        self.url = url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(f"{key}:{secret}".encode()).decode()
        if insecure:
            self.ctx = ssl._create_unverified_context()
        else:
            self.ctx = ssl.create_default_context(cafile=ca_file)

    def call(self, path: str, body: dict | None = None) -> dict:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + "/api/" + path, data=data, method="GET" if body is None else "POST")
        req.add_header("Authorization", self.auth)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            raise ApiError(f"{path}: HTTP {e.code} {e.read()[:300]!r}") from e
        except urllib.error.URLError as e:
            raise ApiError(f"{path}: {e.reason}") from e
        res = json.loads(raw or b"{}")
        # OPNsense answers [] (not {}) for a get on a UUID that doesn't exist
        return res if isinstance(res, dict) else {}


@dataclass
class Step:
    change: dict
    status: str  # "change", "noop", "skip"
    note: str = ""


@dataclass
class Plan:
    steps: list[Step] = field(default_factory=list)

    @property
    def todo(self) -> list[Step]:
        return [s for s in self.steps if s.status == "change"]


def load_changes(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    changes = doc.get("changes")
    if not isinstance(changes, list) or not changes:
        raise ValueError("change file needs a non-empty 'changes' list")
    for i, ch in enumerate(changes):
        if ch.get("action") not in ACTIONS:
            raise ValueError(f"change {i}: action must be one of {ACTIONS}")
        if ch["action"] == "add":
            if not isinstance(ch.get("rule"), dict) or not ch["rule"].get("description"):
                raise ValueError(f"change {i}: 'add' needs a rule with a description")
        elif not ch.get("uuid") and not ch.get("description"):
            raise ValueError(f"change {i}: '{ch['action']}' needs a uuid or a description")
    return doc


def label(ch: dict) -> str:
    if ch["action"] == "add":
        return f"add     '{ch['rule']['description']}'"
    if ch.get("uuid"):
        return f"{ch['action']:<7} {ch['uuid'][:8]}"
    return f"{ch['action']:<7} '{ch['description']}'"


def search_rules(api: Api, phrase: str) -> list[dict]:
    return api.call("firewall/filter/search_rule", {"searchPhrase": phrase, "rowCount": -1}).get("rows", [])


def resolve_uuids(api: Api, changes: list[dict]) -> None:
    """Fill in "uuid" for changes that name a rule by description. Exactly one rule must match."""
    for ch in changes:
        if ch["action"] == "add" or ch.get("uuid"):
            continue
        matches = [r for r in search_rules(api, ch["description"]) if r.get("description") == ch["description"]]
        if len(matches) != 1:
            raise ValueError(f"description {ch['description']!r} matches {len(matches)} rules, need exactly 1")
        ch["uuid"] = matches[0]["uuid"]


def find(api: Api, phrase: str) -> int:
    rows = search_rules(api, phrase)
    for r in rows:
        state = "enabled " if str(r.get("enabled")) == "1" else "disabled"
        print(f"{r.get('uuid', '?')}  {state}  {r.get('interface', '') or '-':<10}  {r.get('description', '')}")
    print(f"{len(rows)} rule(s) match {phrase!r}")
    return 0


def plan_changes(api: Api, changes: list[dict]) -> Plan:
    plan = Plan()
    for ch in changes:
        if ch["action"] == "add":
            desc = ch["rule"]["description"]
            rows = search_rules(api, desc)
            if any(r.get("description") == desc for r in rows):
                plan.steps.append(Step(ch, "noop", "a rule with this description exists"))
            else:
                plan.steps.append(Step(ch, "change"))
            continue

        rule = api.call(f"firewall/filter/get_rule/{ch['uuid']}").get("rule")
        if not rule:
            if ch["action"] == "delete":
                plan.steps.append(Step(ch, "noop", "already gone"))
            else:
                plan.steps.append(Step(ch, "skip", "rule not found"))
            continue
        mismatch = {k: rule.get(k) for k, v in ch.get("expect", {}).items() if str(rule.get(k)) != str(v)}
        if mismatch:
            plan.steps.append(Step(ch, "skip", f"changed since the change file was written: {mismatch}"))
            continue
        enabled = str(rule.get("enabled")) == "1"
        if (ch["action"] == "disable" and not enabled) or (ch["action"] == "enable" and enabled):
            plan.steps.append(Step(ch, "noop", f"already {ch['action']}d"))
        else:
            plan.steps.append(Step(ch, "change", rule.get("description", "")))
    return plan


def mutate(api: Api, ch: dict) -> None:
    if ch["action"] in ("disable", "enable"):
        res = api.call(f"firewall/filter/toggle_rule/{ch['uuid']}/{1 if ch['action'] == 'enable' else 0}", {})
        ok = str(res.get("result", "")).lower() in ("enabled", "disabled")
    elif ch["action"] == "delete":
        res = api.call(f"firewall/filter/del_rule/{ch['uuid']}", {})
        ok = res.get("result") == "deleted"
    else:
        res = api.call("firewall/filter/add_rule", {"rule": ch["rule"]})
        ok = res.get("result") == "saved"
    if not ok:
        raise ApiError(f"{label(ch)}: unexpected answer {res}")


def healthy(api: Api, health_url: str | None, ctx: ssl.SSLContext | None) -> tuple[bool, str]:
    try:
        api.call("firewall/filter/search_rule", {"current": 1, "rowCount": 1})
    except ApiError as e:
        return False, f"firewall API unreachable: {e}"
    if health_url:
        try:
            with urllib.request.urlopen(health_url, timeout=10, context=ctx) as resp:
                if not 200 <= resp.status < 300:
                    return False, f"{health_url} answered {resp.status}"
        except (urllib.error.URLError, OSError) as e:
            return False, f"{health_url}: {e}"
    return True, "health checks passed"


def ask(question: str, timeout: int) -> bool:
    """y within the timeout keeps the change; anything else (or silence) does not."""
    print(f"\n{question} [y/N] (answer within {timeout}s or it rolls back): ", end="", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    if not ready:
        print("\nNo answer.")
        return False
    return sys.stdin.readline().strip().lower() == "y"


def apply_with_rollback(api, plan: Plan, *, confirm, settle: float, health_url=None, health_ctx=None) -> int:
    rev = api.call("firewall/filter/savepoint", {})["revision"]
    print(f"Savepoint {rev}. Unconfirmed changes revert automatically after {ROLLBACK_WINDOW} s.")
    try:
        for step in plan.todo:
            mutate(api, step.change)
            print(f"  done  {label(step.change)}")
        api.call(f"firewall/filter/apply/{rev}", {})
    except Exception:
        api.call(f"firewall/filter/revert/{rev}", {})
        print("A change failed; reverted to the savepoint.")
        raise
    time.sleep(settle)
    ok, why = healthy(api, health_url, health_ctx)
    print(("OK: " if ok else "FAILED: ") + why)
    if ok and confirm():
        api.call(f"firewall/filter/cancel_rollback/{rev}", {})
        print("Kept.")
        return 0
    api.call(f"firewall/filter/revert/{rev}", {})
    print("Reverted.")
    return 2


def main(argv: list[str] | None = None, api: Api | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("change_file", nargs="?")
    ap.add_argument("--find", metavar="TEXT", help="list rules whose fields contain TEXT, then exit")
    ap.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    ap.add_argument("--yes", action="store_true", help="keep the change without asking if health checks pass")
    ap.add_argument("--health-url", help="URL that must answer 2xx after the change")
    ap.add_argument("--confirm-timeout", type=int, default=45, help="seconds to answer (must be < 60)")
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to wait before the health checks")
    ap.add_argument("--ca-file", help="CA bundle for the firewall's certificate")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab use only)")
    args = ap.parse_args(argv)

    if args.confirm_timeout >= ROLLBACK_WINDOW - 5:
        ap.error(f"--confirm-timeout must leave time inside the {ROLLBACK_WINDOW} s rollback window")
    if not args.find and not args.change_file:
        ap.error("give a change file, or --find TEXT")
    doc = None
    if not args.find:
        try:
            doc = load_changes(args.change_file)
        except (OSError, ValueError) as e:
            print(f"Bad change file: {e}", file=sys.stderr)
            return 1

    if api is None:
        try:
            api = Api(
                os.environ["OPNSENSE_URL"],
                os.environ["OPNSENSE_API_KEY"],
                os.environ["OPNSENSE_API_SECRET"],
                ca_file=args.ca_file,
                insecure=args.insecure,
            )
        except KeyError as e:
            print(f"Missing environment variable {e}", file=sys.stderr)
            return 1

    if args.find:
        try:
            return find(api, args.find)
        except ApiError as e:
            print(f"Could not search the rules: {e}", file=sys.stderr)
            return 1

    print(doc.get("description", args.change_file))
    try:
        resolve_uuids(api, doc["changes"])
        plan = plan_changes(api, doc["changes"])
    except ValueError as e:
        print(f"Nothing changed: {e}", file=sys.stderr)
        return 1
    except ApiError as e:
        print(f"Could not read the current rules: {e}", file=sys.stderr)
        return 1
    for step in plan.steps:
        print(f"  {step.status:<6} {label(step.change)}  {step.note}")

    if not plan.todo:
        print("Nothing to change.")
        return 0
    if not args.apply:
        print(f"Dry run: {len(plan.todo)} change(s) would be made. Re-run with --apply.")
        return 0

    def confirm():
        return True if args.yes else ask("Keep these changes?", args.confirm_timeout)

    try:
        return apply_with_rollback(
            api,
            plan,
            confirm=confirm,
            settle=args.settle,
            health_url=args.health_url,
            health_ctx=getattr(api, "ctx", None),
        )
    except ApiError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
