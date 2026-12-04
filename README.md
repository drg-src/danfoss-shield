# danfoss-shield

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

danfoss-shield finds Danfoss StoreView / AK-SM and Dixell (Copeland) XWEB refrigeration controllers on a network you own and reports whether each one's auth endpoint is open. On a Linux gateway it can also drop new inbound internet connections to them until the controllers are patched, and `scan` run as root there checks that the drop rule is present and active.

```
$ python3 danfoss_shield.py check 127.0.0.1 --timeout 2
-- danfoss-shield 1.1.0 -- check 127.0.0.1 --
Scanning 1 address
  1/1 scanned

ADDRESS         CONTROLLER         AUTH    DROP RULE
127.0.0.1:8080  Danfoss StoreView  [OPEN]  [NOT CHECKED] not_root

  [OPEN]    answered without a login (likely vulnerable)
  not_root  the rule check needs root on the gateway

1 address scanned, 1 controller found
note: the rule check covers only the addresses found; other IPv4 or IPv6
  addresses of these controllers are not checked
next: on the gateway, as root, preview the block:
  sudo python3 danfoss_shield.py fix 127.0.0.1 --wan IFACE --dry-run
next: patch the controller; the block only buys time

[EXIT 2] open auth endpoint found
$ echo $?
2
```

Output from a local test page that imitates a StoreView start page. The block is a stopgap until the controllers are patched; see [Limits](#limits) for what was and was not tested.

## Install

Download `danfoss_shield.py`, the `.cdx.json` SBOM and `SHA256SUMS` from the [latest release](https://github.com/drg-src/danfoss-shield/releases/latest) into one folder and run `sha256sum -c SHA256SUMS`; each file should print `OK` (Windows: [Verify a release](DETAILS.md#verify-a-release)).

- Python 3.9 or newer, standard library only
- `fix`: Linux, root, and `nft` or `iptables`
- The rule check in `scan` and `check`: Linux, root, `ip` and `nft` (`iptables` alone only on a kernel without nf_tables)

## Usage

```
python3 danfoss_shield.py scan 192.168.1.0/24
sudo python3 danfoss_shield.py fix --all 192.168.1.0/24 --wan eth0 --dry-run
sudo python3 danfoss_shield.py fix --all 192.168.1.0/24 --wan eth0
sudo python3 danfoss_shield.py fix --rollback
```

`scan` takes ranges you own, `check` takes named hosts. Unused addresses make `scan` exit 1 unless you add `--silent-ok`. Each controller found is then checked for a drop rule, which needs root on the Linux gateway; anywhere else it counts as not verified (exit 4), and `--no-rule-check` turns the check off. For `--wan`, use the interface `ip route show default` names.

## Before you run fix

- Run it on the gateway that forwards internet traffic to the controllers, dry run first, with each controller's internal address (a port-forward rewrites the public address before the rule sees it). If an ISP router's port-forward exposes a controller, deleting it and turning off UPnP is the better fix.
- It drops all new inbound connections to those addresses, including a service company's remote access; open sessions and outbound connections stay. If monitoring loses telemetry, roll back.
- It reads the firewall before and after it writes, refuses rather than guess, and reads every rule back: [What fix does and refuses](DETAILS.md#what-fix-does-and-refuses).
- Rules are live only: a reboot or firewall reload can remove them. The tool prints how to persist them, and as root `scan` exits 4 while a rule is missing.
- As root, run it only from a folder that only root can write, for example `/usr/local/lib/danfoss-shield`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing open as far as it could tell, and every controller found has a drop rule verified present (not a safety statement; with `--no-rule-check` the rule part is not checked) |
| `1` | Error, refusal, interruption, unfinished scan, unknown auth state or failed rule: treat as unknown |
| `2` | Open auth endpoint found (`scan`, `check`) |
| `3` | Root missing where needed, or Python older than 3.9 |
| `4` | A controller's drop rule is not verified present (`scan`, `check`), or `fix` put a rule in place that does not pass the rule check |

2 outranks 4, and 4 outranks 1. More: [Exit codes in detail](DETAILS.md#exit-codes-in-detail).

## Limits

- It finds a controller by the text on its start page (`/`), reads no firmware version and has never run against a real controller.
- The rules and the rule check were tested with real packets in Linux network namespaces (WSL 2), not on a real gateway.
- The rule check covers only the addresses found, and says a drop rule is present and active, not that a controller is protected. One `--wan` interface per `fix` run; an IPv4 sweep does not find IPv6 addresses.
- CI runs the suite on Python 3.9 to 3.14 (Ubuntu) and 3.13 and 3.14 (Windows); the results are on the repository's Actions page.

All limits: [Known limits](DETAILS.md#known-limits).

## Authorized use

`scan` and `check` refuse public addresses unless you pass `--authorized` to confirm you own them or may test them; `fix` on a public address also needs `--routed`. Reports hold internal addresses; keep them out of public issues. See [SECURITY.md](SECURITY.md).

Reference: [DETAILS.md](DETAILS.md). Tests: `python3 tests/run_tests.py`. MIT licence. Independent project, not affiliated with or endorsed by Danfoss or Copeland; their names are used only to say which devices it looks for.

Made by drg-src 🐲
