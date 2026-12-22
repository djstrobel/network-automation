#!/usr/local/bin/php
<?php
/* Restart the gateway watcher (dpinger) when a WAN gateway has been "down" for a while.
 *
 * Why: after a modem restart the link is up and the modem has an address, but dpinger keeps
 * reporting the gateway as down until it is restarted (seen on both WANs; fixed by restarting
 * "Gateway Watcher" in System > Diagnostics > Services, no reboot needed).
 *
 * Safety:
 *  - only looks at the WAN gateways listed in WATCH (not the VPN tunnels)
 *  - acts only after a gateway has been down for MIN_DOWN seconds
 *  - restarts at most once per MIN_BETWEEN seconds, so a real outage causes a restart every
 *    30 minutes at most, not a loop
 *  - exits 1 while a WAN is stuck down (Monit emails "status failed" with the HEAL line when it
 *    first acts, then a reminder per Monit Reminder setting), and 0 once all WANs are healthy again
 *    (Monit emails "status succeeded", which therefore means the gateway really recovered)
 *
 * Manual tests (never touch anything):
 *   gateway_heal.php --dry-run                       what would happen right now
 *   gateway_heal.php --dry-run --simulate=WAN2_DHCP  pretend WAN2_DHCP has been down for a day
 * Options: --min-down=SECONDS overrides MIN_DOWN.
 */
require_once 'config.inc';
require_once 'interfaces.inc';
require_once 'util.inc';
require_once 'plugins.inc.d/dpinger.inc';

const WATCH = ['WAN_DHCP', 'WAN2_DHCP'];
const MIN_DOWN = 600;       // seconds a gateway must be down before we act
const MIN_BETWEEN = 1800;   // seconds between restarts
const STATE = '/var/run/gateway_heal.json';   // cleared on reboot, which is what we want
const PLUGINCTL = '/usr/local/sbin/pluginctl';

$opts = getopt('', ['dry-run', 'simulate:', 'min-down:']);
$dry = isset($opts['dry-run']);
$simulate = $opts['simulate'] ?? null;
$min_down = isset($opts['min-down']) ? (int)$opts['min-down'] : MIN_DOWN;
if ($simulate !== null && !$dry) {
    fwrite(STDERR, "--simulate only works together with --dry-run\n");
    exit(2);
}

$now = time();
$state = is_file(STATE) ? (json_decode(file_get_contents(STATE), true) ?: []) : [];
$down_since = $state['down_since'] ?? [];
$last_restart = $state['last_restart'] ?? 0;

$status = dpinger_status();
$stuck = [];
foreach (WATCH as $gw) {
    $is_down = ($simulate === $gw) || stristr($status[$gw]['status'] ?? '', 'down') !== false;
    if (!$is_down) {
        unset($down_since[$gw]);
        continue;
    }
    if (!isset($down_since[$gw])) {
        $down_since[$gw] = ($simulate === $gw) ? $now - 86400 : $now;
    }
    if ($now - $down_since[$gw] >= $min_down) {
        $stuck[] = $gw;
    }
}

$exit = 0;
if (!empty($stuck) && ($now - $last_restart) >= MIN_BETWEEN) {
    echo sprintf('HEAL: %s down for %d+ s, restarting gateway watcher (dpinger)%s',
        implode(', ', $stuck), $min_down, $dry ? ' [dry run, not restarting]' : '') . PHP_EOL;
    if (!$dry) {
        exec(PLUGINCTL . ' -s dpinger restart 2>&1', $out, $rc);
        echo 'pluginctl exit code ' . $rc . PHP_EOL;
        $last_restart = $now;
    }
} elseif (!empty($stuck)) {
    echo sprintf('HEAL: %s still down, next restart allowed in %d s',
        implode(', ', $stuck), MIN_BETWEEN - ($now - $last_restart)) . PHP_EOL;
}
// Exit 1 for as long as a WAN is stuck down (restarted or waiting), 0 only once it is healthy again.
// So Monit's "failed" email = we acted, and its "succeeded" email = the gateway really recovered.
if (!empty($stuck)) {
    $exit = 1;
}

if (!$dry) {
    file_put_contents(STATE, json_encode(['down_since' => $down_since, 'last_restart' => $last_restart]));
}
exit($exit);
