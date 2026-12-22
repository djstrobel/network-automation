#!/usr/local/bin/php
<?php
/* Alert when ANY gateway is down, even if it is in no gateway group.
 * Gateways that are in a group are skipped: Deciso's gateway_alert covers those. */
require_once 'config.inc';
require_once 'interfaces.inc';
require_once 'util.inc';
require_once 'plugins.inc.d/dpinger.inc';

$in_group = [];
foreach ((new OPNsense\Routing\GatewayGroups())->getGroupsConfig() as $group) {
    foreach ($group['tiers'] as $tier) {
        foreach ($tier as $gwname) {
            $in_group[$gwname] = true;
        }
    }
}

$clean = true;
foreach (dpinger_status() as $gwname => $gw) {
    if (isset($in_group[$gwname])) {
        continue;
    }
    if (stristr($gw['status'] ?? '', 'down') !== false) {
        echo sprintf('MONITOR: %s is down (no gateway group)', $gwname) . PHP_EOL;
        $clean = false;
    }
}
exit($clean ? 0 : 1);
