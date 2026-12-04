# HA WAN Failover

Created and maintained by **[seraphi](https://github.com/nikolaign)**.

**V4.1** - Static policy routes, independent WAN probes and automatic recovery.

A small watchdog for Home Assistant OS that switches the host to a second internet gateway when the primary connection goes down. I built it for a Raspberry Pi, a fiber router and a spare 4G router. It runs inside the Advanced SSH & Web Terminal add-on and uses Python's standard library and Linux policy routing. No separate container is needed.

V4.1 was tested on a Raspberry Pi 3B running HAOS 18.5 with two Huawei routers and Tailscale. Both a simulated outage and a physical fiber outage were tested, including recovery and a full host reboot. The four V4.1 unit tests also passed. Other hardware and network layouts need their own validation.

## Network layout

```text
Internet (primary)                 Internet (backup)
       |                                  |
  Primary router  <------ LAN ------> Backup router
       |                              DHCP disabled
       +---- Ethernet ---- HAOS
       +---- Wi-Fi/LAN --- local devices
```

Both routers need independent working internet connections and LAN addresses in the same IPv4 subnet. Use a LAN-to-LAN connection (not a WAN uplink), one DHCP server on the primary router, and a fixed, unused backup router address outside its DHCP pool. The HA host normally uses the primary gateway. An independent switch is preferable if you also want the LAN path to survive a primary router hardware failure.

Only the HA host's default route changes, not the rest of the network. Local integrations keep their existing addresses. Devices that need their own cloud access may still go offline. A VPN such as Tailscale can reconnect through the backup, but this is not seamless session migration or a replacement for a dual-WAN router.

## Setup

Use a local terminal, not a remote-only connection: this modifies host routes as root. Back up your configuration first. You need the [Advanced SSH & Web Terminal](https://github.com/hassio-addons/app-ssh) add-on (host networking with NET_ADMIN/NET_RAW or equivalent permissions), `python3`, `ip` (iproute2), `bash`, `flock` and a working CA certificate store. Keep SSH on a trusted network, use key authentication, and do not expose the terminal to the internet. Do not disable security settings blindly; if the required permissions are missing, stop and review the add-on documentation.

Copy the repository into `/config/wan_failover` (for example, download the ZIP on your computer and transfer its contents there), or use Git in the add-on if available:

```sh
git clone https://github.com/nikolaign/ha-wan-failover.git /config/wan_failover
cd /config/wan_failover
cp config.example.json config.json
ip -4 route show default
ip -6 route show default
```

Edit `config.json` with your own interface name and both gateway addresses. The example addresses are placeholders. Keep this file private. Reserve unused policy rule priorities 5100–5103, routing tables 42429 and 42430, packet marks 0x40000000 and 0x20000000, route protocol 99 and default route metric 50. These values are reserved by the script; the normal default routes must have a higher metric. Check for conflicts with VPNs and other routing software before proceeding. Both gateways must be reachable through the chosen interface, and the primary route should remain present when its WAN is down. The script does not manage DHCP or DNS; use resolvers reachable through either WAN.

The probe tables stay fixed while the process runs: table 42429 points to the primary, table 42430 to the backup. Exact-match unreachable fallback rules prevent marked probes from falling through to the wrong WAN if their route disappears. The script verifies these objects periodically; it does not rewrite them every probe cycle. First run in monitor mode (temporary probe routing only):

```sh
python3 watchdog.py
```

Check that both gateways report `True`. Stop with Ctrl+C. Then run `bash runner.sh` in the foreground and open a second local terminal for testing:

```sh
touch /config/wan_failover/simulate_primary_down
# After three failed checks (normally ~30–45 seconds), inspect:
sh /config/wan_failover/read_status.sh
ip -4 route get 9.9.9.9
# Remove the flag even if the test fails:
rm -f /config/wan_failover/simulate_primary_down
# After the primary has been healthy for about 60 seconds:
ip -4 route get 9.9.9.9
```

The test flag only simulates primary probe failure; the route switch is real. Test remote access on a separate mobile connection too. Stop the foreground runner with Ctrl+C before enabling startup. For an actual ISP outage test, interrupt only the primary WAN, not the router providing the shared LAN path.

## Start on boot

Add the following item to the existing `init_commands` list in the SSH add-on configuration; keep other items intact. Enable Start on boot and Watchdog for the add-on, then restart the add-on locally.

```yaml
init_commands:
  - "nohup bash /config/wan_failover/runner.sh </dev/null >/dev/null 2>&1 &"
```

Check `sh /config/wan_failover/read_status.sh` and `tail /config/wan_failover/watchdog.log`. The runner restarts the Python process after 20 seconds if it exits. An ownership journal permits cleanup of its own leftover routes after a crash. It refuses unexpected route objects rather than deleting them. Do not change gateway/interface configuration or remove the journal while the process is running. This does not independently supervise the runner, and a host reboot or a full add-on failure should be tested locally.

## Dashboard (optional)

Merge [sensor.yaml](home-assistant/sensor.yaml) into `configuration.yaml` without duplicating the `command_line:` key. If the integration is already loaded, use `command_line.reload` in Developer Tools > Actions; otherwise a normal Core configuration reload/restart may be needed. On memory-constrained hardware, avoid repeated configuration checks or restarts while the system is under load. The dashboard is optional; routing works without it.

Confirm `sensor.wan_failover` exists in Developer Tools > States. Add a Manual dashboard card using [dashboard.yaml](home-assistant/dashboard.yaml). If HA assigned a different entity ID, update the card. The reader checks a local heartbeat file, not the network, and reports `stale` after 120 seconds. Provider attributes retain the original `fiber`/`lte` names, even with other uplink types.

## Notes / removal

- Checks use independent, marked IPv4 HTTPS connections to Cloudflare and Google. They are not comprehensive internet or DNS health tests. Captive portals, endpoint filtering and IPv6-only failures may not be detected correctly.
- Defaults: 15-second check interval, three failed primary checks, 60-second recovery. Actual times vary with probe and system latency. Public IPv6 is intentionally blocked during backup operation to avoid using a broken primary IPv6 route. The backup must support IPv4. More-specific local/VPN routes are not intentionally changed.
- No guarantee of connectivity if the primary router also provides the only LAN path and loses power, both WANs fail, or the HA host freezes. Existing sessions may drop during a switch. No automatic restart of the runner itself is provided.
- To remove: delete only the runner entry from `init_commands`, stop the runner gracefully (or stop the SSH add-on), and use a local terminal to verify the original routes. If a crash left routes behind, with all runner/watchdog processes stopped and the original `config.json` intact, run `python3 /config/wan_failover/watchdog.py --cleanup` from the SSH add-on before deleting files. If necessary temporarily start the add-on without its runner entry. Do not manually flush unknown routes or delete the journal to bypass a conflict. Remove the optional sensor/card afterwards.

## Field test (December 2026)

| Test | V4.1 |
|---|---|
| Simulated failover / failback | 32.2 s / 74.9 s |
| Physical WAN outage / recovery | 29.2 s / 75.8 s |
| Local HA and remote Tailscale access | Passed |
| Full host reboot and automatic startup | Passed |
| Normal probe route mutations | None observed in a 60-second monitor |

Times are measured from the first logged detection, not from physical disconnection. These are observations from one deployment, not guaranteed service levels. The previous implementation repeatedly replaced a single probe route, causing frequent netlink events. V4.1 eliminates those writes during steady-state operation. Memory and storage pressure improved in the short test, but the hardware still experienced intermittent pressure; 24–48 hour stability is not established.

## Upgrade from an older installation

Use local SSH, stop the old runner and watchdog gracefully, and verify their owned routes and journal have been cleaned by the old version before copying files. Keep a backup of the old scripts and configuration. Never delete an ownership journal or flush unrelated routing tables to force an upgrade. Do not run two versions simultaneously. The existing startup command and status reader can be retained. V4.1 status contains health, fiber, lte and active; gateway addresses are not emitted.

Tests: copy `config.example.json` to `config.json` in a clean checkout, then run `python3 -B -m unittest -v test_watchdog` (mocked operations, no real routing changes).

[Architecture and field-test notes (PDF)](HA-WAN-Failover.pdf).

## License and credit

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 seraphi (nikolaign).

If you build on this project, a credit and link to the original repository are appreciated. The copyright and license notices must be retained as required by the MIT License.
