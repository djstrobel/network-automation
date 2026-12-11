"""Offline test for netbox/netbox_sync.py against fake Proxmox, NetBox and Technitium APIs."""

import copy
import importlib.util
import io
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "netbox/netbox_sync.py"
NB = "https://nb/api"
SITE = {"id": 1}


def vm(id_, name, vmid=None, primary=None, **extra):
    return {
        "id": id_,
        "name": name,
        "status": {"value": "active"},
        "vcpus": None,
        "memory": None,
        "disk": None,
        "device": None,
        "site": SITE,
        "custom_fields": {"proxmox_vmid": vmid},
        "tags": [],
        "primary_ip4": primary,
        **extra,
    }


NETBOX = {
    "virtualization/clusters": [{"id": 1, "name": "lab"}],
    "extras/tags": [],
    "dcim/devices": [{"id": 11, "name": "pve-01", "site": SITE}, {"id": 13, "name": "pve-03", "site": SITE}],
    "virtualization/virtual-machines": [
        vm(100, "app-01", vmid=1008, primary={"id": 900}, vcpus="2.00", memory=4096, tags=[{"id": 5}]),
        vm(101, "dns-01"),
        vm(103, "monitor-legacy", primary={"id": 903}),  # seeded under another name, no VMID
        vm(102, "retired-01", vmid=1099),  # gone from Proxmox
    ],
    "virtualization/interfaces": [
        {"id": 300, "virtual_machine": 100, "name": "eth0"},
        {"id": 303, "virtual_machine": 103, "name": "eth0"},
    ],
    "ipam/prefixes": [{"prefix": "10.20.20.0/24"}, {"prefix": "10.20.30.0/24"}],
    "ipam/ip-addresses": [
        {
            "id": 900,
            "address": "10.20.20.8/24",
            "assigned_object_type": "virtualization.vminterface",
            "assigned_object_id": 300,
            "assigned_object": {"virtual_machine": {"id": 100, "name": "app-01"}},
            "tags": [],
        },
        {
            "id": 903,
            "address": "10.20.20.53/24",
            "assigned_object_type": "virtualization.vminterface",
            "assigned_object_id": 303,
            "assigned_object": {"virtual_machine": {"id": 103, "name": "monitor-legacy"}},
            "tags": [],
        },
        # seed-owned, unassigned: leases must never change it
        {
            "id": 901,
            "address": "10.20.20.38/24",
            "status": {"value": "active"},
            "assigned_object_id": None,
            "tags": [{"id": 7, "slug": "ansible-seeded"}],
            "dns_name": "",
        },
        # an earlier lease that has ended: must become deprecated
        {
            "id": 902,
            "address": "10.20.30.77/24",
            "status": {"value": "dhcp"},
            "assigned_object_id": None,
            "tags": [{"id": 8, "slug": "dhcp"}],
            "dns_name": "old",
        },
    ],
}

PVE = {
    "/cluster/resources?type=vm": [
        # stopped container that still lists app-01's address in its config
        {
            "vmid": 100,
            "node": "pve-01",
            "status": "stopped",
            "type": "lxc",
            "name": "stale-ct",
            "maxcpu": 1,
            "maxmem": 536870912,
            "maxdisk": 4000000000,
        },
        # NetBox refuses this one: the run must go on and still fail at the end
        {
            "vmid": 1066,
            "node": "pve-01",
            "status": "running",
            "type": "lxc",
            "name": "bad",
            "maxcpu": 1,
            "maxmem": 536870912,
            "maxdisk": 0,
        },
        {
            "vmid": 1030,
            "node": "pve-03",
            "status": "running",
            "type": "lxc",
            "name": "monitor",
            "maxcpu": 1,
            "maxmem": 536870912,
            "maxdisk": 4000000000,
        },
        {
            "vmid": 1008,
            "node": "pve-01",
            "status": "running",
            "type": "lxc",
            "name": "app-01.example.com",
            "maxcpu": 2,
            "maxmem": 4294967296,
            "maxdisk": 17179869184,
        },
        {
            "vmid": 1004,
            "node": "pve-03",
            "status": "running",
            "type": "lxc",
            "name": "dns-01",
            "maxcpu": 1,
            "maxmem": 1073741824,
            "maxdisk": 8000000000,
        },
        {
            "vmid": 1050,
            "node": "pve-01",
            "status": "stopped",
            "type": "qemu",
            "name": "newvm",
            "maxcpu": 4,
            "maxmem": 2147483648,
            "maxdisk": 0,
        },
        {"vmid": 9000, "node": "pve-01", "status": "stopped", "type": "qemu", "name": "tmpl", "template": 1},
    ],
    "/nodes/pve-01/lxc/100/config": {"net0": "name=eth0,bridge=vmbr0,tag=20,ip=10.20.20.8/24"},
    "/nodes/pve-01/lxc/1066/config": {},
    "/nodes/pve-03/lxc/1030/config": {"net0": "name=eth0,bridge=vmbr0,ip=10.20.20.53/24"},
    "/nodes/pve-01/lxc/1008/config": {"net0": "name=eth0,bridge=vmbr0,tag=20,ip=10.20.20.8/24,gw=10.20.20.1"},
    "/nodes/pve-03/lxc/1004/config": {"net0": "name=eth0,bridge=vmbr0,ip=10.20.20.4/24", "net1": "name=eth1,ip=dhcp"},
}

LEASES = {
    "status": "ok",
    "response": {
        "leases": [
            {
                "scope": "IOT",
                "type": "Dynamic",
                "hardwareAddress": "00-00-5E-00-53-01",
                "address": "10.20.30.50",
                "hostName": "Living Room TV",
            },
            {
                "scope": "SERVERS",
                "type": "Reserved",
                "hardwareAddress": "00-00-5E-00-53-02",
                "address": "10.20.20.38",
                "hostName": "desktop",
            },
        ]
    },
}


class FakeApis:
    def __init__(self):
        self.db = copy.deepcopy(NETBOX)
        self.calls = []

    def http(self, method, url, headers, body=None, insecure=False):
        self.calls.append((method, url, body))
        if "/api/dhcp/leases/list" in url:
            return LEASES
        if "api2/json" in url:
            path = url.split("api2/json")[1]
            if "agent" in path:
                raise urllib.error.HTTPError(url, 403, "no", {}, None)
            return {"data": PVE[path]}
        path, _, query = url[len(NB) + 1 :].partition("/?")
        path = path.rstrip("/")
        if method == "GET":
            return {"results": self._filter(path, dict(urllib.parse.parse_qsl(query))), "next": None}
        if method == "POST" and body.get("name") == "bad":
            raise urllib.error.HTTPError(url, 400, "bad", {}, io.BytesIO(b'{"name":["refused"]}'))
        if method == "PATCH" and "primary_ip4" in body:
            vm_id = int(path.rstrip("/").split("/")[-1])
            ip = next(i for i in self.db["ipam/ip-addresses"] if i["id"] == body["primary_ip4"])
            if (ip.get("assigned_object") or {}).get("virtual_machine", {}).get("id") != vm_id:
                raise urllib.error.HTTPError(url, 400, "x", {}, io.BytesIO(b'{"primary_ip4":["not on this VM"]}'))
        if method == "POST":
            obj = {"id": 500 + len(self.calls), **body}
            if path == "ipam/ip-addresses" and "assigned_object_id" in body:
                owner = next(
                    (
                        i["virtual_machine"]
                        for i in self.db["virtualization/interfaces"]
                        if i["id"] == body["assigned_object_id"]
                    ),
                    None,
                )
                obj["assigned_object"] = {"virtual_machine": {"id": owner}}
            self.db.setdefault(path, []).append(obj)
            return obj
        return {}

    def _filter(self, path, params):
        res = self.db.get(path, [])
        if "name" in params:
            res = [r for r in res if r.get("name") == params["name"]]
        if "slug" in params:
            res = [r for r in res if r.get("slug") == params["slug"]]
        if "address" in params:
            res = [r for r in res if r["address"].split("/")[0] == params["address"]]
        if "tag" in params:
            res = [
                r for r in res if any(isinstance(t, dict) and t.get("slug") == params["tag"] for t in r.get("tags", []))
            ]
        if "virtual_machine_id" in params:
            res = [r for r in res if str(r.get("virtual_machine")) == params["virtual_machine_id"]]
        return res

    @property
    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


@pytest.fixture
def run(monkeypatch):
    """Load a fresh copy of the script (it keeps run state in module globals) and run it."""
    spec = importlib.util.spec_from_file_location("netbox_sync", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    apis = FakeApis()
    monkeypatch.setattr(mod, "http", apis.http)
    monkeypatch.setattr("sys.argv", ["netbox_sync.py"])
    for key, value in {
        "NETBOX_URL": "https://nb",
        "NETBOX_TOKEN": "nbt_fake.token",
        "PVE_URL": "https://pve:8006",
        "PVE_TOKEN_ID": "sync@pve!netbox",
        "PVE_TOKEN_SECRET": "fake",
        "TECHNITIUM_URL": "https://dns:53443",
        "TECHNITIUM_TOKEN": "fake",
    }.items():
        monkeypatch.setenv(key, value)
    rc = mod.main()
    return rc, apis


def test_a_refused_guest_fails_the_run_but_not_the_others(run):
    rc, apis = run
    assert rc == 1
    w = apis.writes
    assert any(c[0] == "PATCH" and c[1].endswith("/virtual-machines/101/") and "primary_ip4" in c[2] for c in w)
    assert any(
        c[0] == "PATCH" and c[1].endswith("/virtual-machines/102/") and c[2].get("status") == "offline" for c in w
    )


def test_stale_guest_does_not_take_another_vms_ip(run):
    _, apis = run
    stale = next(v["id"] for v in apis.db["virtualization/virtual-machines"] if v["name"] == "stale-ct")
    assert not any(c[0] == "PATCH" and "primary_ip4" in c[2] and c[1].endswith(f"/{stale}/") for c in apis.writes)


def test_guest_adopts_seeded_vm_by_ip_instead_of_duplicating(run):
    _, apis = run
    assert not any(c[0] == "POST" and c[2].get("name") == "monitor" for c in apis.writes)
    assert any(
        c[0] == "PATCH"
        and c[1].endswith("/virtual-machines/103/")
        and c[2].get("custom_fields") == {"proxmox_vmid": 1030}
        for c in apis.writes
    )


def test_dhcp_leases(run):
    _, apis = run
    new = [c for c in apis.writes if c[0] == "POST" and c[2].get("address") == "10.20.30.50/24"]
    assert new and new[0][2]["status"] == "dhcp" and new[0][2]["dns_name"] == "living-room-tv"
    assert not any(c[1].endswith("/ip-addresses/901/") for c in apis.writes), "seed-owned IP must be left alone"
    assert any(c[1].endswith("/ip-addresses/902/") and c[2] == {"status": "deprecated"} for c in apis.writes)


def test_dry_run_writes_nothing(monkeypatch):
    spec = importlib.util.spec_from_file_location("netbox_sync", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    apis = FakeApis()
    monkeypatch.setattr(mod, "http", apis.http)
    monkeypatch.setattr("sys.argv", ["netbox_sync.py", "--dry-run"])
    for key in ("NETBOX_URL", "PVE_URL"):
        monkeypatch.setenv(key, "https://nb" if key == "NETBOX_URL" else "https://pve:8006")
    monkeypatch.setenv("NETBOX_TOKEN", "nbt_fake.token")
    monkeypatch.setenv("PVE_TOKEN_ID", "sync@pve!netbox")
    monkeypatch.setenv("PVE_TOKEN_SECRET", "fake")
    monkeypatch.delenv("TECHNITIUM_TOKEN", raising=False)
    mod.main()
    assert [c for c in apis.calls if c[0] != "GET" and "api2/json" not in c[1]] == []
