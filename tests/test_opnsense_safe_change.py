"""scripts/opnsense_safe_change.py against an in-memory fake OPNsense API."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("osc", ROOT / "scripts/opnsense_safe_change.py")
osc = importlib.util.module_from_spec(spec)
sys.modules["osc"] = osc  # dataclasses look the module up by name
spec.loader.exec_module(osc)

U1 = "00000000-0000-4000-8000-000000000001"
U2 = "00000000-0000-4000-8000-000000000002"
U3 = "00000000-0000-4000-8000-000000000003"


class FakeApi:
    def __init__(self, fail_on=None, unreachable_after_apply=False, savepoints=True):
        self.rules = {
            U1: {"description": "Legacy VPN IKE 500", "enabled": "1", "sequence": "141"},
            U2: {"description": "Legacy VPN ESP", "enabled": "1", "sequence": "151"},
            U3: {"description": "Already off", "enabled": "0", "sequence": "161"},
        }
        self.calls = []
        self.fail_on = fail_on
        self.unreachable = False
        self.unreachable_after_apply = unreachable_after_apply
        self.savepoints = savepoints  # False: OPNsense 26.7+, the savepoint API is gone
        self.added = 0

    def call(self, path, body=None):
        self.calls.append(path)
        if self.fail_on and path.startswith(self.fail_on):
            raise osc.ApiError("boom")
        if path.startswith("firewall/filter/get_rule/"):
            rule = self.rules.get(path.rsplit("/", 1)[1])
            return {"rule": rule} if rule else {}
        if path == "firewall/filter/search_rule":
            if self.unreachable:
                raise osc.ApiError("timeout")
            phrase = (body or {}).get("searchPhrase", "")
            rows = [{"uuid": u, **r} for u, r in self.rules.items() if phrase.lower() in r["description"].lower()]
            return {"rows": rows}
        if path == "firewall/filter/savepoint":
            if not self.savepoints:
                raise osc.ApiError("firewall/filter/savepoint: HTTP 404", status=404)
            return {"revision": "1700000000.1"}
        if path.startswith("firewall/filter/toggle_rule/"):
            _, _, _, uuid, enabled = path.split("/")
            self.rules[uuid]["enabled"] = enabled
            return {"result": "Enabled" if enabled == "1" else "Disabled"}
        if path.startswith("firewall/filter/del_rule/"):
            self.rules.pop(path.rsplit("/", 1)[1])
            return {"result": "deleted"}
        if path == "firewall/filter/add_rule":
            self.added += 1
            uuid = f"new-{self.added}"
            self.rules[uuid] = dict(body["rule"])
            return {"result": "saved", "uuid": uuid}
        if path == "firewall/filter/apply" or path.startswith("firewall/filter/apply/"):
            self.unreachable = self.unreachable_after_apply
            return {"status": "OK"}
        return {"status": "ok"}

    def mutations(self):
        return [c for c in self.calls if c.split("/")[2] in ("toggle_rule", "del_rule", "add_rule")]


@pytest.fixture
def change_file(tmp_path):
    def make(changes):
        path = tmp_path / "changes.json"
        path.write_text(json.dumps({"description": "test", "changes": changes}))
        return str(path)

    return make


STANDARD = [
    {"action": "disable", "uuid": U1, "expect": {"description": "Legacy VPN IKE 500"}},
    {"action": "delete", "uuid": U2, "expect": {"sequence": "151"}},
    {"action": "add", "rule": {"description": "Allow DNS to resolver", "interface": "lan"}},
]


def test_dry_run_changes_nothing(change_file):
    api = FakeApi()
    assert osc.main([change_file(STANDARD)], api=api) == 0
    assert api.mutations() == []
    assert "firewall/filter/savepoint" not in api.calls


def test_apply_with_yes_keeps_when_healthy(change_file):
    api = FakeApi()
    assert osc.main([change_file(STANDARD), "--apply", "--yes", "--settle", "0"], api=api) == 0
    assert api.rules[U1]["enabled"] == "0" and U2 not in api.rules and "new-1" in api.rules
    assert "firewall/filter/cancel_rollback/1700000000.1" in api.calls
    assert not any(c.startswith("firewall/filter/revert/") for c in api.calls)


def test_no_confirmation_reverts(change_file, monkeypatch):
    api = FakeApi()
    monkeypatch.setattr(osc, "ask", lambda *a, **k: False)
    assert osc.main([change_file(STANDARD), "--apply", "--settle", "0"], api=api) == 2
    assert "firewall/filter/revert/1700000000.1" in api.calls
    assert not any(c.startswith("firewall/filter/cancel_rollback/") for c in api.calls)


def test_failed_health_check_reverts_even_with_yes(change_file):
    api = FakeApi(unreachable_after_apply=True)
    assert osc.main([change_file(STANDARD), "--apply", "--yes", "--settle", "0"], api=api) == 2
    assert "firewall/filter/revert/1700000000.1" in api.calls


def test_error_mid_change_reverts_and_fails(change_file):
    api = FakeApi(fail_on="firewall/filter/del_rule/")
    assert osc.main([change_file(STANDARD), "--apply", "--yes", "--settle", "0"], api=api) == 1
    assert "firewall/filter/revert/1700000000.1" in api.calls
    assert not any(c.startswith("firewall/filter/apply/") for c in api.calls)


def test_rule_edited_since_change_file_is_skipped(change_file):
    api = FakeApi()
    changes = [{"action": "delete", "uuid": U2, "expect": {"sequence": "999"}}]
    assert osc.main([change_file(changes), "--apply", "--yes", "--settle", "0"], api=api) == 0
    assert U2 in api.rules and api.mutations() == []


def test_already_done_changes_are_noops(change_file):
    api = FakeApi()
    changes = [
        {"action": "disable", "uuid": U3},
        {"action": "delete", "uuid": "00000000-0000-4000-8000-00000000dead"},
        {"action": "add", "rule": {"description": "Legacy VPN ESP"}},
    ]
    assert osc.main([change_file(changes), "--apply", "--yes"], api=api) == 0
    assert "firewall/filter/savepoint" not in api.calls


@pytest.mark.parametrize(
    "changes",
    [
        [],
        [{"action": "nuke", "uuid": U1}],
        [{"action": "delete"}],
        [{"action": "add", "rule": {"interface": "lan"}}],
    ],
)
def test_bad_change_files_are_refused(change_file, changes):
    assert osc.main([change_file(changes)], api=FakeApi()) == 1


def test_confirm_timeout_must_fit_the_rollback_window(change_file):
    with pytest.raises(SystemExit):
        osc.main([change_file(STANDARD), "--confirm-timeout", "60"], api=FakeApi())


def test_find_lists_matching_rules(capsys):
    assert osc.main(["--find", "legacy vpn"], api=FakeApi()) == 0
    out = capsys.readouterr().out
    assert U1 in out and U2 in out and U3 not in out
    assert "2 rule(s) match" in out


def test_find_or_change_file_is_required():
    with pytest.raises(SystemExit):
        osc.main([], api=FakeApi())


def test_rule_named_by_description(change_file):
    api = FakeApi()
    changes = [{"action": "enable", "description": "Already off"}]
    assert osc.main([change_file(changes), "--apply", "--yes", "--settle", "0"], api=api) == 0
    assert api.rules[U3]["enabled"] == "1"


@pytest.mark.parametrize("desc", ["No such rule", "Legacy VPN"])
def test_description_must_match_exactly_one_rule(change_file, desc):
    api = FakeApi()
    api.rules["dup"] = {"description": "Legacy VPN", "enabled": "1", "sequence": "1"}
    api.rules["dup2"] = {"description": "Legacy VPN", "enabled": "1", "sequence": "2"}
    assert osc.main([change_file([{"action": "disable", "description": desc}]), "--apply", "--yes"], api=api) == 1
    assert "firewall/filter/savepoint" not in api.calls and api.mutations() == []


# --- OPNsense 26.7+: no savepoint API, the script rolls back itself ---------------------------


def descriptions(api):
    return sorted(r["description"] for r in api.rules.values())


def test_no_savepoint_api_falls_back_to_client_side(change_file, capsys):
    api = FakeApi(savepoints=False)
    assert osc.main([change_file(STANDARD), "--apply", "--yes", "--settle", "0"], api=api) == 0
    assert api.rules[U1]["enabled"] == "0" and U2 not in api.rules and "new-1" in api.rules
    assert "firewall/filter/apply" in api.calls
    assert "No firewall-side rollback" in capsys.readouterr().out


def test_client_side_no_confirmation_restores_everything(change_file, monkeypatch):
    api = FakeApi(savepoints=False)
    before = descriptions(api)
    monkeypatch.setattr(osc, "ask", lambda *a, **k: False)
    assert osc.main([change_file(STANDARD), "--apply", "--settle", "0"], api=api) == 2
    assert api.rules[U1]["enabled"] == "1"  # re-enabled
    assert descriptions(api) == before  # deleted rule back, added rule gone
    restored = next(r for r in api.rules.values() if r["description"] == "Legacy VPN ESP")
    assert restored["sequence"] == "151"
    assert api.calls.count("firewall/filter/apply") == 2  # the change, then the rollback


def test_client_side_failed_health_check_restores(change_file):
    api = FakeApi(savepoints=False, unreachable_after_apply=True)
    api_rules_before = descriptions(api)
    rc = osc.main([change_file(STANDARD), "--apply", "--yes", "--settle", "0"], api=api)
    # verifying the re-added rule needs search_rule, which this fake keeps unreachable
    assert rc == 3
    assert api.rules[U1]["enabled"] == "1" and descriptions(api) == api_rules_before


def test_client_side_error_mid_change_undoes_what_was_done(change_file):
    api = FakeApi(savepoints=False, fail_on="firewall/filter/del_rule/")
    assert osc.main([change_file(STANDARD), "--apply", "--yes", "--settle", "0"], api=api) == 1
    assert api.rules[U1]["enabled"] == "1" and U2 in api.rules and "new-1" not in api.rules


def test_client_side_ctrl_c_restores(change_file, monkeypatch):
    api = FakeApi(savepoints=False)

    def interrupted(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(osc, "ask", interrupted)
    assert osc.main([change_file(STANDARD), "--apply", "--settle", "0"], api=api) == 2
    assert api.rules[U1]["enabled"] == "1" and "new-1" not in api.rules


def test_forced_client_side_never_takes_a_savepoint(change_file):
    api = FakeApi()
    args = [change_file(STANDARD), "--apply", "--yes", "--settle", "0", "--rollback", "client"]
    assert osc.main(args + ["--confirm-timeout", "120"], api=api) == 0
    assert "firewall/filter/savepoint" not in api.calls


def test_forced_server_side_fails_cleanly_without_savepoints(change_file):
    api = FakeApi(savepoints=False)
    args = [change_file(STANDARD), "--apply", "--yes", "--rollback", "server"]
    assert osc.main(args, api=api) == 1
    assert api.mutations() == []


def test_flatten_turns_option_fields_into_selected_keys():
    rule = {
        "enabled": "1",
        "interface": {"lan": {"value": "LAN", "selected": 1}, "wan": {"value": "WAN", "selected": 0}},
        "protocol": {"any": {"value": "any", "selected": 0}, "TCP": {"value": "TCP", "selected": "1"}},
        "categories": {},
    }
    assert osc.flatten(rule) == {"enabled": "1", "interface": "lan", "protocol": "TCP"}


def test_rules_to_the_firewall_itself_are_flagged():
    assert osc.targets_firewall({"destination_net": "(self)"})
    assert osc.targets_firewall({"destination_net": {"(self)": {"value": "This Firewall", "selected": 1}}})
    assert not osc.targets_firewall({"destination_net": "lan"})
