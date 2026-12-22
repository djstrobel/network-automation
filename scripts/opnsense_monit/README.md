# OPNsense Monit gateway checks

Two small [Monit](https://docs.opnsense.org/manual/monit.html) check scripts for OPNsense
that close two gaps in how it reports a dead WAN link.

## The problem

1. **The stock check misses ungrouped gateways.** OPNsense ships a Monit check called
   `gateway_alert`. It only reports gateways that are members of a *gateway group*. Move to
   "default gateway switching" for WAN failover (no group) and a dead backup WAN produces no
   email at all: the monitoring just stops covering it, silently.
2. **A gateway can stay "down" after the link is back.** After a modem restart the interface
   has link and an address, but the gateway monitor (dpinger) keeps reporting the gateway as
   down until it is restarted. Restarting the "Gateway Watcher" service fixes it; a reboot is
   not needed.

## The scripts

| Script | What it does |
| --- | --- |
| [`gateway_alert_all.php`](gateway_alert_all.php) | Exits 1 (so Monit alerts) if any gateway that is **not** in a gateway group is `down`. Group members stay covered by the stock check, so nothing is reported twice. Alerts on `down` only, not loss or latency, which flap too often on a cellular backup. |
| [`gateway_heal.php`](gateway_heal.php) | If a WAN gateway has been `down` for 10 minutes, restarts dpinger, at most once per 30 minutes. Exits 1 while a WAN is stuck and 0 once it is healthy, so Monit's "succeeded" email means the gateway really recovered. |

Design points for `gateway_heal.php`:

- **Small blast radius.** It only watches the WAN gateways listed in `WATCH`, not VPN tunnels.
- **No restart loops.** Minimum down time before acting, and a minimum gap between restarts. A
  real upstream outage costs one harmless restart every 30 minutes at most.
- **Honest status.** Exit code follows the gateway's real state, not "did I act this cycle".
  (The first version exited 0 right after its restart and Monit reported "succeeded" while the
  modem was still dead; that is why the exit code works the way it does now.)
- **Safe to test.** `--dry-run` never restarts or writes state; `--simulate=<GATEWAY>` (dry run
  only) pretends a gateway has been down for a day.
- State lives in `/var/run`, which is cleared on reboot.

## Install

Copy the scripts to `/usr/local/bin/` on the firewall (not into the Monit scripts directory,
which updates can overwrite) and make them executable. The OPNsense root shell is `csh`:
type `sh` first if pasting a multi-line heredoc.

```sh
chmod 755 /usr/local/bin/gateway_alert_all.php /usr/local/bin/gateway_heal.php
php -l /usr/local/bin/gateway_heal.php                      # syntax check, runs nothing
/usr/local/bin/gateway_heal.php --dry-run                   # silent when both WANs are healthy
/usr/local/bin/gateway_heal.php --dry-run --simulate=WAN2_DHCP
```

Then in **Services > Monit > Settings > Service Settings** add one service per script:
Type `Custom`, Path as above, Tests `NonZeroStatus`. In **Alert Settings**, set *Reminder* to
how often you want a repeat while a check keeps failing (counted in Monit polling cycles;
120 cycles is about 4 hours at a 2 minute poll). Reminder applies to every alert for that
recipient.

Edit `WATCH` in `gateway_heal.php` if your WAN gateways are not named `WAN_DHCP` and `WAN2_DHCP`.

## Testing

These run inside OPNsense's PHP environment (`dpinger_status()`, `GatewayGroups`), so CI cannot
execute them: there is no OPNsense in a Python container. They are checked by hand with
`php -l` and the `--dry-run` / `--simulate` options above. Both are running on a real firewall:
the alert check has been through a real outage, and the heal script's restart has fired once in
one. The current exit-code behavior of the heal script has so far only been tested with the
dry-run options.
