# danfoss-shield - details

Reference for the [README](README.md): look up what you need.

- [Where to run it](#where-to-run-it)
- [What it does](#what-it-does)
- [Identification and Copeland](#identification-and-copeland)
- [Check your firmware](#check-your-firmware)
- [More usage](#more-usage)
- [What fix does and refuses](#what-fix-does-and-refuses)
- [JSON report, schema 1](#json-report-schema-1)
- [Files and settings](#files-and-settings)
- [Exit codes in detail](#exit-codes-in-detail)
- [Verify a release](#verify-a-release)
- [What was tested](#what-was-tested)
- [Known limits](#known-limits)
- [Legal and intended use](#legal-and-intended-use)

## Where to run it

- `scan`, `check` and `shodan` need Python 3.9 or newer, on Linux or Windows. The rule check after a scan needs root on the Linux gateway with `ip` and `nft`; anywhere else a found controller is not checked and the run exits 4.
- `fix` belongs on the router or gateway that forwards internet traffic to the controllers. Its rules sit in the FORWARD path and match the internal (LAN) address: a port-forwarded public address is rewritten before that chain, so a rule on it never matches.
- A port-forward on an ISP or consumer router: delete it and turn off UPnP. That closes the exposure without this tool.

## What it does

- **Scan.** Probes ports 80, 443, 8080, 8443, 3080 and 3443 and reads the page at `/` only, without following redirects.
- **Auth endpoint.** After a fingerprint match, one GET to the auth endpoint: `open` (HTTP 200 with a data body), `closed` (401 or 403, or 404 on a Danfoss page) or `unknown` (a login redirect, an HTML or empty 200, a server error, a 404 on an XWEB page, or an unfinished probe).
- **Silent addresses.** An address that never answers is printed and, by default, makes a range sweep exit 1 (`--silent-ok` turns that off, at the price of missing a controller behind a filter). A scan where nothing answered exits 1; this machine's own addresses never count as an answer.
- **Deadline.** Each probe stops after the larger of 10 s and 3 times `--timeout`; a slow host counts as unknown.
- **Rule check.** For each controller found, `scan` and `check` read the firewall once (60 s limit) and report the drop rule as `present`, `not_present` or `not_checked`, with a [reason](#json-report-schema-1). `present` needs our rule active for every uplink, forwarding on, and no visible `notrack` or redirect in front of it. Everything else exits 4. `present` means an active drop rule was found, not that the controller is protected.
- **Block.** `fix` drops new connections arriving on the WAN interface to each controller address (IPv6 when you give it), for example on nftables: `iifname "<wan>" ip daddr <controller-address> ct state new counter drop comment danfoss_shield`.
- **Backup and rollback.** `fix` saves your rules first and changes nothing if that fails. `fix --rollback` removes only the tool's own table (`inet danfoss_shield`) and rules with its exact tag; look-alikes are left alone.
- **Shodan lookup.** Optional and read-only, limited to your `--net` range and the six ports; it needs `--authorized`.
- **Suricata rules and timer.** Optional; see [Files and settings](#files-and-settings).

## Identification and Copeland

Dixell is now Copeland ([brand page](https://www.copeland.com/en-gb/brands/dixell)). As of 24 November 2026:

- Copeland's bulletin of 14 October 2026 puts XWEB EVO at end of service ([French-language PDF](https://dixell.fr/wp-content/uploads/2026/10/Recommandations-pour-une-utilisation-securisee-des-superviseurs-XWEB-v1.0.pdf)).
- CISA [ICSA-26-057-10](https://www.cisa.gov/news-events/ics-advisories/icsa-26-057-10) lists XWEB PRO up to 1.12.1 (300D, 500D, 500B) as affected; Copeland's [February 2026 bulletin](https://webapps.copeland.com/dixell/Content/Pages/SystemSoftwareUpdate/XWEB-PRO/Security%20update%20%20XWEB-PRO%20-%20Product_Bulletin_February_2026.pdf) names firmware 1.13 as the fix.

What the tool does:

- A page containing "StoreView", "Danfoss", "AK-SM" or "System Manager" is labelled "Danfoss StoreView" (checked first); one containing "Dixell" or "XWEB" is labelled "Dixell/Copeland XWEB".
- It cannot tell XWEB EVO from PRO and reads no version, so it cannot say whether a controller is in an advisory's range.
- The XWEB auth-endpoint check (`/cgi-bin/dixell.cgi`) is not tied to any advisory; its result says nothing about whether a version is affected.

## Check your firmware

The tool reads no firmware version, and neither unit shows one before login ([AK-SM 800A user guide](https://assets.danfoss.com/documents/590332/BC337629891709en-001101.pdf)). Log in yourself, then (as of 24 November 2026):

- **Danfoss AK-SM 800A:** Info > About. CISA [ICSA-25-140-03](https://www.cisa.gov/news-events/ics-advisories/icsa-25-140-03): fixed in R4.2 and R4.3.1. CISA [ICSA-26-328-03](https://www.cisa.gov/news-events/ics-advisories/icsa-26-328-03) lists the AK-SM 8xxA series up to 5.4.0 as affected by a web server flaw that needs no login (CVE-2026-129713), with the fix due in a 5.5.x release; until then: no public address, remote access only through a VPN, Strict Mode, strong unique passwords. The tool does not test for this flaw; a closed result or exit 0 says nothing about it.
- **Copeland XWEB PRO:** up to 1.12.1 affected; 1.13 is the fix.
- **Copeland XWEB EVO:** end of service, no more security fixes; XWEB PRO is the supported platform.

## More usage

```bash
python3 danfoss_shield.py check 192.168.1.40 192.168.1.41
python3 danfoss_shield.py scan 192.168.1.0/24 -o report.json
python3 danfoss_shield.py scan 192.168.1.0/24 --json > report.json
sudo python3 danfoss_shield.py fix 203.0.113.10 --wan eth0 --routed --authorized --dry-run
read -rs SHODAN_API_KEY && export SHODAN_API_KEY
python3 danfoss_shield.py shodan --net <your-public-range>/29 --authorized
```

- `-o` picks the format by extension (`.json`, `.csv`, else text) and writes 0600 on Linux; a shell redirect uses your umask.
- The table shows at most 50 rows; the report file lists every controller.
- `--routed` is for a controller on a routed public address of yours with no port-forward in front.
- Give the Shodan key by environment variable, not `--api-key`: a flag lands in shell history and the process list. `--net` must be your own public range; more matches than one page, or results outside the range, exit 1.

## What fix does and refuses

`fix` refuses before changing anything:

- a public target without `--routed` and `--authorized` (global IPv6, Teredo, 6to4 and NAT64 count as public);
- an IPv4-mapped IPv6 target, an address of this machine, or one of your default gateways;
- a WAN name that is not letters, digits, `_`, `.` or `-` (at most 15) or does not exist.

A real run reads the firewall first and refuses, with no forward rule changed, when:

- the rules cannot be read (also when `nft` cannot print JSON);
- the iptables FORWARD chain is not active;
- our table or tagged block holds a rule that names an address and is not ours, matches a named set, or names an interface `fix` cannot write back. Way out: `fix --rollback`, then `fix` with every controller address.

It rebuilds our rules as a whole (earlier targets kept) when our table is stopped or off the forward hook, another iptables rule comes first, or `--force` is given. On nftables that is one transaction; on iptables the rules are absent for a moment. A dry run reads no forward rules.

After writing, every rule is read back: not found exits 1; found but failing the rule check (forwarding off, another uplink without a rule, `notrack`, a redirect) exits 4, and `scan` reports the controller as unverified until that changes. One `fix` or rollback runs at a time; a hung command is stopped after 30 s.

- `--force` allows a default-gateway target; it lifts no other refusal. Use it only after a dry run.
- Without `--wan`, the interface is auto-detected only when the default routes name exactly one.
- After blocking, test local access from an in-store terminal; if monitoring loses telemetry, `fix --rollback`.
- Rules are live only. A reboot or a firewall reload (`systemctl reload nftables`, `ufw reload`, `netfilter-persistent reload`) can remove them; add them to your firewall config to keep them (the tool prints how). Rollback leaves boot persistence you added yourself.

## JSON report, schema 1

`-o x.json` (`scan`, `check`, `shodan`) and `--json` (`scan`, `check`, on stdout) write the same document: ASCII, control characters replaced, missing values `null`. It never holds your command line, an API key or a local path. It does hold internal addresses and page snippets: keep it out of public issues.

Top-level keys: `schema` (`"danfoss-shield/report"`), `schema_version` (`1`), `tool`, `command`, `started_utc`, `finished_utc`, `exit_code`, `status`, `summary`, `results`.

| `status` | Exit | Meaning |
|---|---|---|
| `vulnerable` | 2 | An open auth endpoint was found |
| `unverified` | 4 | Nothing open, but a controller has no drop rule verified present |
| `incomplete` | 1 | Something was unfinished or unknown (`shodan`: page cut short or results discarded) |
| `rule_check_off` | 0 | Controllers found with `--no-rule-check`; nothing open or unknown |
| `complete` | 0 | Everything probed, nothing open or unknown, every rule verified (not a safety statement) |
| `lookup_only` | 0 | `shodan` finished; it probes nothing |
| `error` | 1 | `--json` only: the run ended in an error |

`vulnerable` outranks `unverified`, which outranks `incomplete`.

Result keys (`scan`, `check`): `ip`, `port`, `controller`, `match`, `auth`, `partial_probe` (ports that did not finish; the result is then `unknown`), `timestamp`, `body_snippet` (first 150 characters of `/`, local addresses only), `rule`, `rule_reason`. For `shodan`: `ip`, `port`, `controller`, `org`.

| `rule_reason` | Meaning |
|---|---|
| `missing` | Not every uplink has a drop rule for it |
| `not_canonical` | A rule for it in our table is not our drop rule |
| `chain_not_hooked` | Our table or chain is not active |
| `foreign_rule` | Our table or tagged block holds a rule that is not ours |
| `not_first` | Another iptables rule comes before ours |
| `untracked_traffic` | `notrack` can switch off tracking for forwarded traffic |
| `redirected_traffic` | A rule can send forwarded traffic past the forward hook |
| `forwarding_off` | This host does not forward |
| `route_via_wan` | Its route leaves through an uplink |
| `local_address` | The address belongs to this host |
| `tool_failed` | A firewall or route read failed |
| `wan_unknown` | The uplinks could not be told |
| `not_linux`, `not_root`, `no_backend` | The check needs Linux, root, and nft or iptables |
| `too_many` | More than 1,024 addresses |
| `rule_check_off` | `--no-rule-check` |

`rule_reason` is `null` when the rule is present.

Summary keys (`scan`, `check`): `total`, `probe_errors`, `silent`, `own`, `silent_own`, `all_refused`, `unresolved`, `nothing_answered`, `silent_ok`, `export_failed` (always false in a written file; `--json` carries the real outcome), `rule_check`, `rule_backend`, `rule_checked_utc`, `rule_present`, `rule_not_present`, `rule_not_checked`, `incomplete`, `ipv6_unchecked` (true whenever a controller was found). For `shodan`: `matches`, `outside`, `truncated`.

- Fields may be added within schema 1; a removal or change of meaning is schema 2. CSV and TXT do not carry the report.
- `--json` prints one document for exit 0, 1, 2 and 4; messages go to stderr. The error document has every top-level key, `status` `"error"`, `summary` and `results` `null`, and an `error_kind` (`interrupted`, `refused`, `failed`, `os_error`, `unexpected`).
- If the `-o` write fails, `--json` still prints the document with `export_failed` true. Exit 3, the old-Python check and argument errors leave stdout empty. `--json` is refused with `--install-timer` and the Suricata options.
- A reader closing the pipe early never changes the exit code; any other stdout write failure exits 1 (an open endpoint still exits 2).

## Files and settings

- **Folders.** Normal user: `~/.config/danfoss-shield/config` and `~/.local/share/danfoss-shield/`; root: `/etc/danfoss-shield/` and `/var/lib/danfoss-shield/`. Flags override the config; a bad number in the config is ignored with a message. Limits: `--timeout` 0.1 to 120 s, `--workers` 1 to 256, `--rate-limit` 0.1 to 1000 or 0.
- **Data.** The log (command lines with any API key masked, host name, addresses found), firewall backups and saved rules, created 0700 and 0600 on Linux. Treat it like the reports.
- **Output file.** Written as a new file and renamed into place. A link, device or other special file at the name is refused before the scan. As root, the folder must exist, be root's own, have no link in its path and no folder above it writable by others (sticky folders excepted).
- **Root.** Child tools run with a fixed system PATH and only `LC_ALL=C`.
- **Timer.** `--install-timer` (root on Linux only) installs a systemd timer that runs the verifying scan every 6 hours with `--silent-ok` and writes `scans/scan-latest.json`. An open, unknown or unverified controller fails the unit; it never re-applies a rule. The script and its Python must sit in root-only folders. The unit has no systemd sandboxing.
- **Old user timers** from an earlier release keep running after an upgrade: `systemctl --user disable --now danfoss-shield.timer`, delete its two units from `~/.config/systemd/user`, and install again as root.
- **Suricata.** `--install-suricata` writes alert rules for the two auth endpoints (plain HTTP only; they also fire on this tool's scans). List the file under `rule-files` in `suricata.yaml` and check with `suricata -T`. `--remove-suricata` deletes it.

## Exit codes in detail

The table is in the [README](README.md#exit-codes). Beyond it:

- `fix` never exits 2. It exits 1 on a failed target, a refusal (always 1), a failed step, an incomplete scan or a name that does not resolve (the others are still blocked); 4 when a rule is read back but fails the rule check. 4 outranks 1. A dry run never exits 4.
- `scan` and `check` exit 2 whenever an endpoint is open, even if the scan was incomplete, a rule is missing or the report write failed.
- `--install-timer` and the Suricata options exit 1 on failure; the timer also on a refusal.
- Exit 0 is not a statement that the controllers are safe.

## Verify a release

Each release carries `danfoss_shield.py`, the SBOM `danfoss-shield-<version>.cdx.json` and `SHA256SUMS`. Linux: `sha256sum -c SHA256SUMS` (each file prints `OK`). Windows PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 .\danfoss_shield.py
Get-FileHash -Algorithm SHA256 .\danfoss-shield-*.cdx.json
```

Compare each hash with its line in `SHA256SUMS` (case does not matter). Checksums show the download matches what was published; they are not signed, so they do not prove who made the file. The SBOM is CycloneDX 1.7 with one component (MIT, its SHA-256, no dependencies) and has not been validated with CycloneDX tools. `python tools/make_release.py` builds the three files; `--check` rebuilds and compares.

## What was tested

| What | Where | Result |
|---|---|---|
| Test suite, firewall layer mocked | Windows 11 | 660+ passed, 20 skipped |
| Test suite, firewall layer mocked | Linux (WSL 2), and as root | 690+ passed; as root 680+ passed, 1 skipped |
| The script as root on a real kernel (nftables 1.1.6, iptables 1.8.11 nf_tables, kernel 6.18), dummy private addresses | Linux (WSL 2) | 80+ passed, 0 failed, 1 skipped (Suricata not installed) |
| Rule check, `fix`, repairs and rollback in throwaway network namespaces, with real packets | Linux (WSL 2) | 80+ passed, 0 failed; host rules and files unchanged |

The namespace run: scans exit 4 before `fix` and 0 after (IPv4 and IPv6); WAN connections, direct and through a port-forward, dropped by the rules and back after rollback; each broken state tried (table deleted or stopped, a foreign rule, a wrong uplink, an old chain, an iptables rule ahead of ours) found and repaired or refused; a `notrack` rule: the scan and `fix` exit 4 and `fix` leaves it in place; the scan exits 0 once it is removed. The root run: rules on both backends checked against the kernel and rolled back; refusal of an unsafe or unknown WAN name, an IPv4-mapped target, the gateway, the host's own address and a public target without `--routed`; the timer install refused for a non-root-owned script; the `-o` folder rules. `systemd-analyze verify` passed on the generated units; the timer was never enabled.

CI (`.github/workflows/tests.yml`) runs the suite on Ubuntu 22.04 with Python 3.9 to 3.14, Ubuntu 24.04 with 3.14 and Windows with 3.13 and 3.14, a compile check and a release-file rebuild (it does not check the files attached to a release); the results are on the repository's Actions page.

Not tested: real Danfoss or XWEB devices (made-up pages and local test servers only); a real gateway (namespaces only, not with iptables-legacy, not with a conntrack helper); a bridging gateway; the Suricata rules in Suricata; a TLS 1.0 server, and macOS.

## Known limits

- A controller is found only when `/` shows a fingerprint text; no version is read.
- One `--wan` per `fix` run; run it once per uplink. An IPv4 sweep does not find IPv6 addresses, and the rule check covers only the addresses found. A gateway that bridges instead of routing may not pass the controllers' traffic through these rules.
- Only new inbound connections are dropped: open sessions stay, and connections a conntrack helper marks as related are not covered.
- The rule check sees the FORWARD path only: relays on the gateway itself (a reverse proxy, `socat`, SSH `-L`, Docker's userland proxy), tunnels and VPN servers, and eBPF, XDP or `tc` redirects are not covered. It sees `nft` `fwd` and `dup` statements, and an iptables `TEE` target with a readable name in the nftables ruleset; it does not read the legacy iptables mangle table.
- A verified result needs a scan as root, which parses device answers as root.
- Without JSON output from `nft` the check gives not checked and `fix` refuses. iptables older than 1.6 does not accept `-w 5`; use nftables there. With the iptables backend and no `nft` tool, `fix` cannot see a stopped iptables-nft table; the warning after the read-back says so.
- The firewall lock exists on Linux only. If the lock file cannot be created, the run continues without it and says so. Ctrl+C does not cut a probe still connecting (it ends within `--timeout`).
- A range or hostname answer over 65,536 addresses is refused (1,024 for `fix`). Several targets add up; there is no total cap. A hostname is resolved by your DNS; give addresses for `fix`. IPv4 spellings like `192.168.010.5` or `10.1` are refused.
- A host that refuses every port is printed as such; an on-path party could hide a controller that way.
- Probes accept TLS 1.0 and the widest default ciphers; nothing is verified.

Blocking buys time. Patch the controllers, replace end-of-life models, or put them behind a VPN.

## Legal and intended use

`scan`, `check` and `fix` refuse public targets unless you pass `--authorized`; `fix` also needs `--routed`. Probing machines you do not own can be an offence in the EU and elsewhere (for example the UK Computer Misuse Act or the US CFAA). Use it only on systems you own or are authorized in writing to test.

This is a defensive tool. After a fingerprint match it sends one GET to the auth endpoint (`/xml.cgi?action=getauth` for Danfoss, `/cgi-bin/dixell.cgi` for Dixell/Copeland), reads at most 2 KB and stores none of it. The Shodan lookup is read-only and stores no banners.

Found someone else's exposed controller? Do not touch it; report it to the owner, the vendor or your national CERT. See [SECURITY.md](SECURITY.md).

Provided "AS IS" under the MIT licence, without warranty (see [LICENSE](LICENSE)). danfoss-shield is an independent project, not affiliated with, endorsed by or supported by Danfoss or Copeland. Danfoss, StoreView, AK-SM, Dixell, XWEB and Copeland are names or trademarks of their owners, used only to say which devices the tool looks for.
