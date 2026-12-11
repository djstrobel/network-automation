#!/usr/bin/env python3
"""Apply OPNsense firewall rule changes safely: dry run by default, automatic rollback,
health check, and explicit confirmation before anything is kept.

How a change is applied (--apply):
  1. Every change in the change file is checked against the live firewall first. A rule
     whose fields no longer match the "expect" block (someone edited it since the change
     was written) is skipped, never touched. Changes that are already in place are no-ops.
  2. The changes are made and applied, with one of two rollback mechanisms (--rollback):
     server  OPNsense up to 26.1: the firewall takes a savepoint and reverts by itself
             60 s after the apply unless the script cancels the rollback. This also
             recovers a change that cuts the script off from the API.
     client  OPNsense 26.7 and later, which removed the savepoint API: the script saves
             each affected rule first and puts it back itself (re-enable/disable, re-add
             a deleted rule, delete an added one, apply again, verify). It cannot help if
             the change cuts this machine off from the API; keep a console session open.
     auto    (default) server when the firewall offers savepoints, otherwise client.
  3. The script checks it can still reach the API (and --health-url, if given).
  4. You confirm within --confirm-timeout seconds (default 45, inside the 60 s window).
     "y" keeps the change. Anything else, no answer, Ctrl-C or a failed health check
     reverts it. With --yes the change is kept when the health checks pass (pipelines).
  A failure while making the changes reverts them immediately.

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

Exit codes: 0 done (or nothing to do), 1 error, 2 rolled back,
            3 client-side rollback incomplete: check the rules by hand.
"""

from __future__ import annotations

import argparse
import base64
import copy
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
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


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
            raise ApiError(f"{path}: HTTP {e.code} {e.read()[:300]!r}", status=e.code) from e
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


def apply_with_rollback(
    api, plan: Plan, *, confirm, settle: float, health_url=None, health_ctx=None, rev: str | None = None
) -> int:
    """Server-side rollback (OPNsense <= 26.1): savepoint, apply, confirm or revert."""
    rev = rev or api.call("firewall/filter/savepoint", {})["revision"]
    print(f"Savepoint {rev}. Unconfirmed changes revert automatically after {ROLLBACK_WINDOW} s.")
    try:
        for step in plan.todo:
            mutate(api, step.change)
            print(f"  done  {label(step.change)}")
        api.call(f"firewall/filter/apply/{rev}", {})
    except BaseException:
        api.call(f"firewall/filter/revert/{rev}", {})
        print("A change failed or was interrupted; reverted to the savepoint.")
        raise
    try:
        time.sleep(settle)
        ok, why = healthy(api, health_url, health_ctx)
        print(("OK: " if ok else "FAILED: ") + why)
        keep = ok and confirm()
    except KeyboardInterrupt:
        keep = False
    if keep:
        api.call(f"firewall/filter/cancel_rollback/{rev}", {})
        print("Kept.")
        return 0
    api.call(f"firewall/filter/revert/{rev}", {})
    print("Reverted.")
    return 2


def flatten(rule: dict) -> dict:
    """Turn a get_rule answer into add_rule input: option fields come back as
    {key: {"value": ..., "selected": 0|1}} and go back as the selected keys, comma-joined."""
    out = {}
    for k, v in rule.items():
        if isinstance(v, dict):
            if v and all(isinstance(o, dict) and "selected" in o for o in v.values()):
                out[k] = ",".join(key for key, o in v.items() if str(o["selected"]) == "1")
            continue  # other nested structures are read-only
        out[k] = v
    return out


def targets_firewall(rule: dict) -> bool:
    """Best effort: does this rule govern traffic to the firewall itself (incl. its API)?"""
    return any(flatten(rule).get(f) in ("(self)", "This Firewall") for f in ("destination_net", "destination"))


class Undo:
    """What the script changed, newest last, and how to put it back."""

    def __init__(self, api):
        self.api = api
        self.saved: dict[str, dict] = {}  # uuid -> rule as it was before the change
        self.log: list[tuple[str, str]] = []  # (action, uuid)

    def snapshot(self, plan: Plan) -> None:
        for step in plan.todo:
            ch = step.change
            if ch["action"] != "add":
                rule = self.api.call(f"firewall/filter/get_rule/{ch['uuid']}").get("rule")
                if not rule:
                    raise ApiError(f"{label(ch)}: rule vanished before the change")
                self.saved[ch["uuid"]] = copy.deepcopy(rule)

    def run(self, ch: dict) -> None:
        if ch["action"] == "add":
            res = self.api.call("firewall/filter/add_rule", {"rule": ch["rule"]})
            if res.get("result") != "saved" or not res.get("uuid"):
                raise ApiError(f"{label(ch)}: unexpected answer {res}")
            self.log.append(("add", res["uuid"]))
        else:
            mutate(self.api, ch)
            self.log.append((ch["action"], ch["uuid"]))

    def restore(self) -> bool:
        """Undo in reverse order, apply, then verify. True when everything is back."""
        problems = []
        for action, uuid in reversed(self.log):
            try:
                if action in ("disable", "enable"):
                    was = "1" if str(self.saved[uuid].get("enabled")) == "1" else "0"
                    self.api.call(f"firewall/filter/toggle_rule/{uuid}/{was}", {})
                elif action == "delete":
                    res = self.api.call("firewall/filter/add_rule", {"rule": flatten(self.saved[uuid])})
                    if res.get("result") != "saved":
                        raise ApiError(f"unexpected answer {res}")
                else:
                    self.api.call(f"firewall/filter/del_rule/{uuid}", {})
            except ApiError as e:
                problems.append(f"undo {action} {uuid[:8]}: {e}")
        try:
            self.api.call("firewall/filter/apply", {})
        except ApiError as e:
            problems.append(f"apply: {e}")
        problems += self.verify()
        for p in problems:
            print(f"  ROLLBACK PROBLEM: {p}")
        return not problems

    def verify(self) -> list[str]:
        problems = []
        for action, uuid in self.log:
            try:
                if action in ("disable", "enable"):
                    now = self.api.call(f"firewall/filter/get_rule/{uuid}").get("rule") or {}
                    if str(now.get("enabled")) != str(self.saved[uuid].get("enabled")):
                        problems.append(f"{uuid[:8]} is not back to enabled={self.saved[uuid].get('enabled')}")
                elif action == "delete":
                    desc = flatten(self.saved[uuid]).get("description", "")
                    if not any(r.get("description") == desc for r in search_rules(self.api, desc)):
                        problems.append(f"deleted rule {desc!r} was not re-added")
                elif self.api.call(f"firewall/filter/get_rule/{uuid}").get("rule"):
                    problems.append(f"added rule {uuid[:8]} is still there")
            except ApiError as e:
                problems.append(f"verify {uuid[:8]}: {e}")
        return problems


def apply_client_side(api, plan: Plan, *, confirm, settle: float, health_url=None, health_ctx=None) -> int:
    """Client-side rollback (OPNsense 26.7+, no savepoint API): the script undoes its own changes."""
    undo = Undo(api)
    undo.snapshot(plan)
    print("No firewall-side rollback on this OPNsense version: this script saved the affected rules")
    print("and will put them back itself. It can't if the change cuts this machine off from the API.")
    risky = [s for s in plan.todo if targets_firewall(s.change.get("rule") or undo.saved.get(s.change.get("uuid"), {}))]
    for s in risky:
        print(f"  WARNING: {label(s.change)} governs traffic to the firewall itself; keep console access handy.")

    def roll_back(why: str) -> int:
        print(f"{why} Rolling back...")
        if undo.restore():
            print("Reverted and verified.")
            return 2
        print("Rollback INCOMPLETE: check the rules above in the GUI.", file=sys.stderr)
        return 3

    try:
        for step in plan.todo:
            undo.run(step.change)
            print(f"  done  {label(step.change)}")
        api.call("firewall/filter/apply", {})
    except ApiError as e:
        print(f"Error: {e}", file=sys.stderr)
        rc = roll_back("A change failed.")
        return 1 if rc == 2 else rc
    except KeyboardInterrupt:
        return roll_back("\nInterrupted.")
    try:
        time.sleep(settle)
        ok, why = healthy(api, health_url, health_ctx)
        print(("OK: " if ok else "FAILED: ") + why)
        keep = ok and confirm()
    except KeyboardInterrupt:
        keep = False
    if keep:
        print("Kept.")
        return 0
    return roll_back("Not confirmed.")


def take_savepoint(api, mode: str) -> str | None:
    """The savepoint revision for server-side rollback, or None for client-side.
    auto picks client when the firewall has no savepoint API (it answers 404 on 26.7+)."""
    if mode == "client":
        return None
    try:
        return api.call("firewall/filter/savepoint", {})["revision"]
    except ApiError as e:
        if mode == "auto" and e.status == 404:
            return None
        raise


def main(argv: list[str] | None = None, api: Api | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("change_file", nargs="?")
    ap.add_argument("--find", metavar="TEXT", help="list rules whose fields contain TEXT, then exit")
    ap.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    ap.add_argument("--yes", action="store_true", help="keep the change without asking if health checks pass")
    ap.add_argument("--health-url", help="URL that must answer 2xx after the change")
    ap.add_argument(
        "--rollback",
        choices=("auto", "server", "client"),
        default="auto",
        help="server: OPNsense savepoint (<= 26.1); client: the script restores the rules itself (26.7+)",
    )
    ap.add_argument("--confirm-timeout", type=int, default=45, help="seconds to answer (< 55 unless --rollback client)")
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to wait before the health checks")
    ap.add_argument("--ca-file", help="CA bundle for the firewall's certificate")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab use only)")
    args = ap.parse_args(argv)

    if args.rollback != "client" and args.confirm_timeout >= ROLLBACK_WINDOW - 5:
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
        rev = take_savepoint(api, args.rollback)
        opts = {"confirm": confirm, "settle": args.settle, "health_url": args.health_url}
        opts["health_ctx"] = getattr(api, "ctx", None)
        if rev:
            return apply_with_rollback(api, plan, rev=rev, **opts)
        return apply_client_side(api, plan, **opts)
    except KeyboardInterrupt:
        return 2
    except ApiError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
