# network-automation

Network automation examples built the way I'd build them for production: Ansible roles and
Python tools for Cisco IOS / IOS-XE, Proxmox networking, NetBox and OPNsense. Each one does
something useful, and each one is written so a change is easy to review, safe to rerun, and
hard to get wrong at 2 a.m.

Everything here is adapted from automation I run against real equipment. Hostnames,
addresses and credentials are replaced with documentation values (`example.com`,
RFC 5737 `192.0.2.0/24`, `10.20.0.0/16`).

Built with AI pair-programming (Claude); every piece designed and reviewed by me, with tests run in CI.

## What's here

| Path | What it does | What it shows |
| --- | --- | --- |
| [`roles/cisco_config_backup`](roles/cisco_config_backup) | Saves `show running-config` (plus VLAN, port and trunk state for switches) to `backups/<host>/` | Secret redaction (types 0/5/7/8/9, RADIUS/TACACS keys, PSKs, SNMP) with a leak check that fails before anything is written; volatile lines removed so files only change when the config does |
| [`roles/switch_trunks`](roles/switch_trunks) | Sets trunk allowed-VLAN lists, descriptions, and turns EEE off on listed ports | Resource modules (`ios_l2_interfaces`) instead of raw CLI; pre-flight checks that ports and VLANs exist; post-change check-mode pass that must find nothing to change |
| [`roles/linux_p2p_link`](roles/linux_p2p_link) | Builds a direct point-to-point link (e.g. 10G replication) with ifupdown2; extra hosts join by routed /32 on a dummy interface | Staged rollout by tag, `serial: 1`, `ifreload --syntax-check` before apply, verification of carrier, addressing, reachability and jumbo frames (DF-bit ping) |
| [`playbooks/proxmox_vm_nic_move.yml`](playbooks/proxmox_vm_nic_move.yml) | Moves a VM's NICs between bridges / VLAN tags live, one at a time | Change-window shape: pre-checks (VLAN seen on the trunk, MAC matches), change, post-checks (nothing pending, tap in the right VLAN), `vm_nic_move_mode=rollback` |
| [`netbox/seed.yml`](netbox/seed.yml) | Seeds NetBox with VLANs, prefixes, devices, interfaces, cables, cluster, VMs, IPs | Source of truth as code, idempotent, never deletes |
| [`netbox/netbox_sync.py`](netbox/netbox_sync.py) | Keeps NetBox's VMs (and optionally DHCP leases) in step with Proxmox | Writes only real differences, never deletes (marks offline / deprecated), won't fight the seed or hand edits; dry-run mode |
| [`scripts/opnsense_monit`](scripts/opnsense_monit) | Two Monit checks for OPNsense: email when any gateway is down (even one in no gateway group, which the stock check ignores), and restart a stuck gateway watcher after a modem comes back | Closes a silent monitoring gap; rate-limited self-heal with no restart loops; exit codes that report the real state; `--dry-run` / `--simulate` test modes |
| [`scripts/opnsense_safe_change.py`](scripts/opnsense_safe_change.py) | Applies firewall rule changes from a JSON change file | Dry run by default; guards against rules edited since the change was written; automatic rollback (OPNsense savepoint on ≤ 26.1; on 26.7+, which removed that API, the script snapshots and restores the rules itself and verifies), health check, explicit confirmation |

## Design choices

- **Dry run first.** Every playbook supports `--check --diff`; the scripts default to dry run.
- **Idempotent.** A second run changes nothing. `switch_trunks` proves it by re-applying in
  check mode after the change and failing if anything would still change.
- **Validate before and after.** Pre-flight checks stop a run before it touches anything
  (missing VLANs, wrong NIC names, untagged guests that would lose their network).
  Post-checks confirm the result instead of trusting a zero exit code.
- **Small blast radius.** `serial: 1` where a mistake could cut off access; the NIC move
  pauses between NICs; the firewall tool rolls itself back unless a human (or a health
  check) confirms.
- **Rollback is a mode, not a plan.** The NIC move has `vm_nic_move_mode=rollback`; the
  firewall tool reverts on any failure, unconfirmed change or Ctrl-C, and checks the
  revert took.
- **No secrets in the repo, or in the logs.** Credentials come from Ansible Vault or
  environment variables. Device output that holds secrets is `no_log`. Backups are redacted,
  and a separate leak check blocks the write if redaction missed something. gitleaks runs in
  pre-commit and CI over the full history.
- **Variables are declared.** Role defaults are documented and prefixed with the role name;
  input is validated with `assert` (and `argument_specs` for the backup role).

## Layout

```
├── ansible.cfg
├── requirements.yml            # collections, pinned to major versions
├── requirements-dev.txt        # ansible-core, linters, test tools
├── inventories/example/        # sample inventory, group_vars, host_vars, vault.yml.example
├── roles/
│   ├── cisco_config_backup/
│   ├── switch_trunks/
│   └── linux_p2p_link/
├── playbooks/                  # thin wrappers around the roles + the NIC-move change playbook
├── netbox/                     # seed playbook + sample data, netbox_sync.py
├── scripts/                    # opnsense_safe_change.py, opnsense_monit/ (gateway Monit checks)
├── examples/                   # sample inputs for the NIC move and the firewall tool
├── tests/                      # pytest + a redaction integration playbook
├── .github/workflows/ci.yml    # GitHub Actions
└── .gitlab-ci.yml              # the same pipeline for GitLab
```

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
# Using a pipx-installed Ansible instead? Network devices need an SSH library in its venv:
#   pipx inject ansible-core ansible-pylibssh
ansible-galaxy collection install -r requirements.yml

# Credentials
cp inventories/example/vault.yml.example inventories/example/group_vars/all/vault.yml
$EDITOR inventories/example/group_vars/all/vault.yml
ansible-vault encrypt inventories/example/group_vars/all/vault.yml

# Point the inventory at your devices, then:
ansible-playbook playbooks/cisco_backup.yml --ask-vault-pass
ansible-playbook playbooks/switch_trunks.yml --check --diff --ask-vault-pass
```

`host_key_checking` is left on: add devices to `known_hosts` before the first run.

### Firewall changes

```bash
export OPNSENSE_URL=https://192.0.2.1 OPNSENSE_API_KEY=... OPNSENSE_API_SECRET=...
scripts/opnsense_safe_change.py --find "LAB TEST"                         # look up rules (uuid, state)
scripts/opnsense_safe_change.py examples/opnsense_change.json            # dry run
scripts/opnsense_safe_change.py examples/opnsense_change.json --apply    # apply, confirm or roll back
# --rollback auto|server|client: auto uses the savepoint API when the firewall has it
```

### NetBox

```bash
ansible-playbook netbox/seed.yml -e netbox_url=https://netbox.example.com --ask-vault-pass
NETBOX_URL=... NETBOX_TOKEN=... PVE_URL=... PVE_TOKEN_ID=... PVE_TOKEN_SECRET=... \
  netbox/netbox_sync.py --dry-run
```

## Testing and CI

```bash
yamllint --strict .
ansible-lint                     # production profile
ruff check . && ruff format --check .
pytest                           # redaction regexes, netbox_sync, opnsense_safe_change
ansible-playbook tests/redaction_playbook.yml
for pb in playbooks/*.yml netbox/seed.yml; do ansible-playbook --syntax-check "$pb"; done
pre-commit install               # the same checks plus gitleaks on every commit
```

GitHub Actions and GitLab CI run all of the above, plus a gitleaks scan of the full git history.

The Python tests use fake APIs, so they need no lab. The redaction tests run the role's own
regexes against a config full of fake secrets of every supported kind. They check that
every secret is removed, that non-secret lines like `key chain` or `service password-encryption`
are kept, that redaction is idempotent, and that the leak check does not misfire on
`secret 9 <REDACTED>`.

## License

MIT
