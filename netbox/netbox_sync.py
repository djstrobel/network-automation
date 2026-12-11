#!/usr/bin/env python3
"""Keep NetBox's Proxmox guests (and DHCP leases) current.

Reads every VM and container from the Proxmox API (read-only token) and, in NetBox's
cluster, creates or updates each one: Proxmox VMID, node, status, vCPUs, memory, disk,
interfaces and IPv4 addresses. Guests that are gone from Proxmox are marked "offline",
never deleted. Everything it creates or changes gets the tag "auto-sync".

Rules that keep it from fighting the seed / your edits:
  - matches NetBox VMs by the proxmox_vmid custom field, else by short name, else by an
    IP the guest has that's already on a NetBox VM without a VMID
  - only writes fields whose value differs (so NetBox's changelog shows real changes)
  - never touches name, role, comments or description of an existing VM
  - an IP that already exists in NetBox and is assigned elsewhere is left alone (logged)
  - sets a primary IPv4 only when the VM has none

DHCP leases (optional, when TECHNITIUM_TOKEN is set): every IPv4 lease Technitium hands out
becomes an IP address in NetBox with status "dhcp", the client's host name as DNS name and
MAC + scope in the description, tagged "dhcp". Only addresses that are tagged "dhcp" and
not on an interface are ever updated, so the seed's and your own IPs are never touched.
An address whose lease is gone is marked "deprecated", never deleted.

Standard library only, so it runs on any host with python3 (cron, systemd timer, CI job).
Settings come from the environment, never from arguments (they would show up in ps):
  NETBOX_URL, NETBOX_TOKEN, NETBOX_CLUSTER (default "lab"),
  PVE_URL, PVE_TOKEN_ID (user@realm!name, read-only role), PVE_TOKEN_SECRET,
  TECHNITIUM_URL, TECHNITIUM_TOKEN (optional: DHCP leases)
  PVE_INSECURE=1 / TECHNITIUM_INSECURE=1 to skip TLS verification for self-signed
  certificates (off by default; prefer installing the CA)
Run by hand:  netbox_sync.py --dry-run   (prints what it would change, writes nothing)
"""

import argparse
import ipaddress
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

TAG = "auto-sync"
DHCP_TAG = "dhcp"
# addresses that are never worth recording (loopback, link-local, Docker bridges)
SKIP_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12")]
SKIP_IFACE = re.compile(r"^(lo|docker\d*|br-[0-9a-f]+|veth.*|tailscale\d*|cni\d*|flannel.*)$")

dry_run = False
changes = 0
problems = 0


def log(msg):
    print(msg, flush=True)


# ---------------------------------------------------------------- HTTP helpers
def http(method, url, headers, body=None, insecure=False):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    ctx = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


class NetBox:
    def __init__(self, url, token):
        self.url = url.rstrip("/") + "/api"
        scheme = "Bearer" if token.startswith("nbt_") else "Token"
        self.h = {"Authorization": f"{scheme} {token}", "Accept": "application/json"}

    def get(self, path, **params):
        """All results of a list endpoint (follows pagination)."""
        url = f"{self.url}/{path}/?" + urllib.parse.urlencode({**params, "limit": 500}, doseq=True)
        out = []
        while url:
            page = http("GET", url, self.h)
            out += page["results"]
            url = page.get("next")
        return out

    def one(self, path, **params):
        res = self.get(path, **params)
        return res[0] if res else None

    def create(self, path, body, what):
        global changes
        changes += 1
        log(f"  + {what}")
        if dry_run:
            return {"id": None, **body}
        return http("POST", f"{self.url}/{path}/", self.h, body)

    def patch(self, path, obj_id, body, what):
        global changes
        changes += 1
        log(f"  ~ {what}: {', '.join(f'{k}={v}' for k, v in body.items() if k != 'tags')}")
        if dry_run or obj_id is None:
            return None
        return http("PATCH", f"{self.url}/{path}/{obj_id}/", self.h, body)


class Proxmox:
    def __init__(self, url, token_id, secret, insecure=False):
        self.url = url.rstrip("/") + "/api2/json"
        self.h = {"Authorization": f"PVEAPIToken={token_id}={secret}"}
        self.insecure = insecure

    def get(self, path):
        return http("GET", f"{self.url}{path}", self.h, insecure=self.insecure)["data"]


# ---------------------------------------------------------------- Proxmox side
def keep_ip(addr):
    try:
        ip = ipaddress.ip_interface(addr)
    except ValueError:
        return False
    return ip.version == 4 and not any(ip.ip in n for n in SKIP_NETS)


def lxc_ips(pve, node, vmid):
    """{iface: [cidr]} from the container's config (static addresses only)."""
    out = {}
    cfg = pve.get(f"/nodes/{node}/lxc/{vmid}/config")
    for key, val in cfg.items():
        if not re.fullmatch(r"net\d+", key):
            continue
        opts = dict(p.split("=", 1) for p in val.split(",") if "=" in p)
        ip = opts.get("ip", "")
        if keep_ip(ip):
            out.setdefault(opts.get("name", key), []).append(ip)
    return out


def qemu_ips(pve, node, vmid):
    """{iface: [cidr]} from the QEMU guest agent; {} if there's no agent or no rights."""
    try:
        res = pve.get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces")
    except urllib.error.HTTPError:
        return {}
    out = {}
    for iface in res.get("result", []):
        name = iface.get("name", "")
        if SKIP_IFACE.match(name):
            continue
        for a in iface.get("ip-addresses", []):
            cidr = f"{a.get('ip-address')}/{a.get('prefix')}"
            if a.get("ip-address-type") == "ipv4" and keep_ip(cidr):
                out.setdefault(name, []).append(cidr)
    return out


# ---------------------------------------------------------------- NetBox side
def with_tag(obj_tags, tag_id):
    ids = [t["id"] if isinstance(t, dict) else t for t in (obj_tags or [])]
    return ids if tag_id in ids else ids + [tag_id]


def sync_ips(nb, vm, ips, tag_id):
    """Interfaces + IPs for one VM. Returns the first IPv4 it saw (for primary)."""
    first = None
    for iface_name, addrs in ips.items():
        iface = None

        def get_iface(iface_name=iface_name):
            # looked up / created only when an address actually needs it
            nonlocal iface
            if iface is None and vm["id"] is not None:
                iface = nb.one("virtualization/interfaces", virtual_machine_id=vm["id"], name=iface_name)
            if iface is None:
                iface = nb.create(
                    "virtualization/interfaces",
                    {"virtual_machine": vm["id"], "name": iface_name, "tags": [tag_id]},
                    f"{vm['name']}: interface {iface_name}",
                )
            return iface

        for cidr in addrs:
            first = first or cidr
            existing = nb.get("ipam/ip-addresses", address=cidr.split("/")[0])
            if not existing:
                nb.create(
                    "ipam/ip-addresses",
                    {
                        "address": cidr,
                        "status": "active",
                        "assigned_object_type": "virtualization.vminterface",
                        "assigned_object_id": get_iface()["id"],
                        "tags": [tag_id],
                    },
                    f"{vm['name']}: {cidr} on {iface_name}",
                )
                continue
            ip = existing[0]
            if ip.get("assigned_object_id") is None:
                nb.patch(
                    "ipam/ip-addresses",
                    ip["id"],
                    {
                        "assigned_object_type": "virtualization.vminterface",
                        "assigned_object_id": get_iface()["id"],
                        "tags": with_tag(ip["tags"], tag_id),
                    },
                    f"{vm['name']}: assign {cidr} to {iface_name}",
                )
            elif not (
                ip.get("assigned_object_type") == "virtualization.vminterface"
                and (ip.get("assigned_object") or {}).get("virtual_machine", {}).get("id") == vm["id"]
            ):
                # not an error: someone (the seed or you) owns it
                other = ((ip.get("assigned_object") or {}).get("virtual_machine") or {}).get("name")
                if other:
                    log(
                        f"  ! {vm['name']}: {cidr} is on NetBox VM {other!r}; left alone. If that's "
                        f"the same guest, delete one of the two in NetBox"
                    )
                else:
                    log(f"  ! {vm['name']}: {cidr} is already assigned elsewhere in NetBox; left alone")
    return first


# ---------------------------------------------------------------- DHCP leases
def dns_label(name):
    """A host name NetBox accepts as dns_name ('' if nothing usable)."""
    name = re.sub(r"[^0-9a-z_.-]+", "-", (name or "").strip().lower()).strip("-.")
    return re.sub(r"\.{2,}", ".", name)


def sync_leases(nb, url, token, tag_ids, insecure=False):
    """Technitium DHCP leases -> NetBox IPs tagged dhcp. Returns the number of problems."""
    q = urllib.parse.urlencode({"token": token})
    res = http("GET", f"{url.rstrip('/')}/api/dhcp/leases/list?{q}", {"Accept": "application/json"}, insecure=insecure)
    if res.get("status") != "ok":
        log(f"  ! Technitium: {res.get('status')} {res.get('errorMessage', '')}")
        return 1
    leases = [le for le in res["response"].get("leases", []) if keep_ip(le.get("address", "") + "/32")]
    prefixes = [ipaddress.ip_network(p["prefix"]) for p in nb.get("ipam/prefixes", family=4)]
    log(f"Technitium: {len(leases)} DHCP leases")
    live = set()
    for le in leases:
        addr = ipaddress.ip_address(le["address"])
        live.add(str(addr))
        nets = [n for n in prefixes if addr in n]
        plen = max(nets, key=lambda n: n.prefixlen).prefixlen if nets else 24
        mac = (le.get("hardwareAddress") or "").replace("-", ":").lower()
        want = {
            "status": "dhcp",
            "dns_name": dns_label(le.get("hostName")),
            "description": f"DHCP {le.get('type', '').lower()} lease, {mac}, scope {le.get('scope', '?')}"[:200],
        }
        ip = nb.one("ipam/ip-addresses", address=str(addr))
        if ip is None:
            nb.create(
                "ipam/ip-addresses",
                {"address": f"{addr}/{plen}", **want, "tags": tag_ids},
                f"lease {addr} {want['dns_name']}",
            )
            continue
        tags = {t["slug"] for t in ip.get("tags", [])}
        if DHCP_TAG not in tags or ip.get("assigned_object_id") is not None:
            continue  # the seed's, yours, or on an interface: not ours to change
        diff = {k: v for k, v in want.items() if (ip["status"]["value"] if k == "status" else ip.get(k)) != v}
        if diff:
            nb.patch("ipam/ip-addresses", ip["id"], diff, f"lease {addr}")
    # leases that ended: deprecated, never deleted
    for ip in nb.get("ipam/ip-addresses", tag=DHCP_TAG):
        a = ip["address"].split("/")[0]
        if a not in live and ip.get("assigned_object_id") is None and ip["status"]["value"] != "deprecated":
            nb.patch("ipam/ip-addresses", ip["id"], {"status": "deprecated"}, f"lease {a} ended")
    return 0


def main():
    global dry_run, problems
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="print changes, write nothing")
    dry_run = ap.parse_args().dry_run

    env = os.environ
    nb = NetBox(env["NETBOX_URL"], env["NETBOX_TOKEN"])
    pve = Proxmox(env["PVE_URL"], env["PVE_TOKEN_ID"], env["PVE_TOKEN_SECRET"], insecure=env.get("PVE_INSECURE") == "1")
    cluster_name = env.get("NETBOX_CLUSTER", "lab")

    cluster = nb.one("virtualization/clusters", name=cluster_name)
    if not cluster:
        sys.exit(f"NetBox has no cluster named {cluster_name!r} (run netbox/seed.yml first)")
    tag = nb.one("extras/tags", slug=TAG) or nb.create(
        "extras/tags",
        {"name": TAG, "slug": TAG, "color": "607d8b", "description": "Kept in step by netbox-sync (Proxmox)"},
        f"tag {TAG}",
    )
    tag_id = tag["id"]
    devices = {d["name"]: d for d in nb.get("dcim/devices", cluster_id=cluster["id"])}
    nb_vms = nb.get("virtualization/virtual-machines", cluster_id=cluster["id"])
    by_vmid = {
        v["custom_fields"].get("proxmox_vmid"): v for v in nb_vms if v["custom_fields"].get("proxmox_vmid") is not None
    }
    by_name = {v["name"].split(".")[0].lower(): v for v in nb_vms}
    by_id = {v["id"]: v for v in nb_vms}

    guests = [g for g in pve.get("/cluster/resources?type=vm") if not g.get("template")]
    log(
        f"Proxmox: {len(guests)} guests; NetBox cluster {cluster_name}: {len(nb_vms)} VMs"
        + (" (dry run)" if dry_run else "")
    )

    claimed = set()  # NetBox VM ids already matched to a Proxmox guest

    def sync_guest(g):
        global problems
        vmid, node = g["vmid"], g["node"]
        short = g.get("name", f"vm{vmid}").split(".")[0]
        vm = by_vmid.get(vmid)
        if vm is None:
            # by name only if that NetBox VM isn't already another guest's
            cand = by_name.get(short.lower())
            if cand and cand["id"] not in claimed and cand["custom_fields"].get("proxmox_vmid") in (None, vmid):
                vm = cand
        try:
            ips = (lxc_ips if g["type"] == "lxc" else qemu_ips)(pve, node, vmid)
        except urllib.error.HTTPError as e:
            log(f"  ! {short}: can't read its network config from Proxmox ({e.code})")
            problems += 1
            ips = None
        if vm is None:
            # by IP: a VM (e.g. seeded under another name) that already has this guest's
            # address and no VMID of its own is this guest; adopt it instead of duplicating
            for cidr in [c for addrs in (ips or {}).values() for c in addrs]:
                ip = nb.one("ipam/ip-addresses", address=cidr.split("/")[0])
                owner = ((ip or {}).get("assigned_object") or {}).get("virtual_machine") or {}
                cand = by_id.get(owner.get("id"))
                if cand and cand["id"] not in claimed and cand["custom_fields"].get("proxmox_vmid") in (None, vmid):
                    log(f"{short} ({g['type']} {vmid}): matched NetBox VM {cand['name']!r} by {cidr}")
                    vm = cand
                    break
        want = {
            "status": "active" if g["status"] == "running" else "offline",
            "vcpus": float(g.get("maxcpu") or 0) or None,
            "memory": int(g.get("maxmem", 0) // 1048576) or None,  # MB
            "disk": int(g.get("maxdisk", 0) // 1000000) or None,  # MB (NetBox 4.x)
            # a VM pinned to a node needs that node's site
            "device": (devices.get(node) or {}).get("id"),
            "site": ((devices.get(node) or {}).get("site") or {}).get("id"),
            "custom_fields": {"proxmox_vmid": vmid},
        }
        if vm is None:
            # two guests with one name (e.g. an old copy): the second gets "-<vmid>"
            name = short if short.lower() not in by_name else f"{short}-{vmid}"
            log(f"{name} ({g['type']} {vmid} on {node}): new")
            vm = nb.create(
                "virtualization/virtual-machines",
                {
                    "name": name,
                    "cluster": cluster["id"],
                    "tags": [tag_id],
                    **{k: v for k, v in want.items() if v is not None},
                },
                f"VM {name}",
            )
            vm.setdefault("name", name)
            by_name[name.lower()] = vm
        else:
            claimed.add(vm["id"])
            have = {
                "status": vm["status"]["value"],
                "vcpus": float(vm["vcpus"]) if vm.get("vcpus") is not None else None,
                "memory": vm.get("memory"),
                "disk": vm.get("disk"),
                "device": (vm.get("device") or {}).get("id"),
                "site": (vm.get("site") or {}).get("id"),
                "custom_fields": {"proxmox_vmid": vm["custom_fields"].get("proxmox_vmid")},
            }
            diff = {k: v for k, v in want.items() if v is not None and have.get(k) != v}
            if diff:
                log(f"{vm['name']} ({g['type']} {vmid} on {node}):")
                diff["tags"] = with_tag(vm["tags"], tag_id)
                nb.patch("virtualization/virtual-machines", vm["id"], diff, f"VM {vm['name']}")

        if ips is None:
            return
        first = sync_ips(nb, vm, ips, tag_id)
        if first and not vm.get("primary_ip4") and vm.get("id") is not None and not dry_run:
            ip = nb.one("ipam/ip-addresses", address=first.split("/")[0])
            # only an address that's really on this VM (a stale guest may still list another VM's IP)
            if (
                ip
                and ip.get("assigned_object_type") == "virtualization.vminterface"
                and (ip.get("assigned_object") or {}).get("virtual_machine", {}).get("id") == vm["id"]
            ):
                nb.patch(
                    "virtualization/virtual-machines",
                    vm["id"],
                    {"primary_ip4": ip["id"]},
                    f"VM {vm['name']} primary IP",
                )

    for g in sorted(guests, key=lambda g: g["vmid"]):
        # one guest NetBox refuses doesn't stop the others; the run still ends as failed
        try:
            sync_guest(g)
        except urllib.error.HTTPError as e:
            problems += 1
            log(
                f"  ! {g.get('name', g['vmid'])} (VMID {g['vmid']}): HTTP {e.code} "
                f"{e.read().decode(errors='replace')[:400]}"
            )

    # guests NetBox knows (by VMID) that Proxmox no longer has: offline, never deleted
    live = {g["vmid"] for g in guests}
    for vmid, vm in by_vmid.items():
        if vmid not in live and vm["status"]["value"] not in ("offline", "decommissioning"):
            log(f"{vm['name']} (VMID {vmid}): gone from Proxmox")
            nb.patch(
                "virtualization/virtual-machines",
                vm["id"],
                {"status": "offline", "tags": with_tag(vm["tags"], tag_id)},
                f"VM {vm['name']}",
            )

    if env.get("TECHNITIUM_TOKEN"):
        dhcp_tag = nb.one("extras/tags", slug=DHCP_TAG) or nb.create(
            "extras/tags",
            {
                "name": DHCP_TAG,
                "slug": DHCP_TAG,
                "color": "03a9f4",
                "description": "Address from a DHCP lease (netbox-sync, Technitium)",
            },
            f"tag {DHCP_TAG}",
        )
        try:
            problems += sync_leases(
                nb,
                env["TECHNITIUM_URL"],
                env["TECHNITIUM_TOKEN"],
                [dhcp_tag["id"], tag_id],
                insecure=env.get("TECHNITIUM_INSECURE") == "1",
            )
        except (urllib.error.HTTPError, urllib.error.URLError) as e:
            log(f"  ! DHCP leases: {e}")
            problems += 1

    log(f"Done: {changes} change(s){' would be made' if dry_run else ''}, {problems} problem(s).")
    return 1 if problems else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:500]
        sys.exit(f"HTTP {e.code} from {e.url}: {body}")
    except (urllib.error.URLError, KeyError) as e:
        sys.exit(f"netbox-sync failed: {e!r}")
