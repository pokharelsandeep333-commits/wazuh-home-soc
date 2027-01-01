# Evidence

Screenshots from my live Wazuh dashboard. Server names, the browser address bar and the Wazuh API ID are blurred. All of them are from October 2026, when Wazuh ran at home and both servers ran on AWS.

## CIS hardening on the web server (Oct 9 2026)

Before: **53%** (127 passed, 110 failed, 42 not applicable), scan finished 13:03.

![CIS score before hardening, 53%](cis-webserver-before-53.png)

After two hardening batches: **65%** (172 passed, 90 failed, 17 not applicable), scan finished 13:37. "Not applicable" dropped from 42 to 17 mostly because installing auditd made the audit checks applicable.

![CIS score after hardening, 65%](cis-webserver-after-65.png)

## Brute-force attack chain (Oct 9 2026)

I attacked both of my servers: 10 SSH logins as a fake user, then a real login, then creating and deleting a user. Threat Hunting → Events filtered on `rule.id:(5712 or 40112 or 40501)` shows 9 alerts. On each server the chain runs brute force (5712, level 10), then failed logins followed by a success (40112, level 12), then an attack followed by a new user (40501, level 15), all within a few minutes. Times are US Central (UTC−5); server names are blurred.

![Threat Hunting events: the brute-force chain on both servers](threat-hunting-bruteforce-events.png)

The same chain in the dashboard view for the web server: 4 alerts, 3 of them at level 12 or above.

![Threat Hunting dashboard showing the brute-force chain](threat-hunting-bruteforce-chain.png)

## Discord alert (Oct 14 2026)

The end-to-end test after moving the SIEM to new hardware: six requests for `/.env` from one IP made rule 100212 (level 10) fire on the DNS server, and Wazuh posted it to the private `#wazuh-alerts` channel. The source IP and agent name are blurred. (The rule is level 8 since December 2026, so it no longer pings.)

<img src="discord-alert-100212.png" alt="Discord message from Wazuh: rule 100212, repeated secrets-file probes, level 10" width="420">

## Tailscale policy tests

The `tests` block of the live Tailscale policy. Tagged servers must reach the Wazuh host on TCP 1514, and every other listed path (enrollment port 1515, SSH, the dashboard, the indexer, SMB, RDP, the old Wazuh host and server-to-server SSH) must be denied. Tailscale refuses to save the policy if any of these fails. The old host's Tailscale IP is blurred.

<img src="tailscale-policy-tests.png" alt="Tailscale policy tests: accept wazuh-laptop:1514, deny 1515, 22, 443, 9200, 445, 3389 and tag:server:22" width="600">

## AWS root console login caught (Oct 10 2026)

My own root console login, pulled from CloudTrail by the manager and caught by custom rule 100200 at level 12. It belongs to agent `wazuh.manager` because no agent is involved: the manager reads CloudTrail from S3. The source IP is blurred.

![Threat Hunting: rule 100200, AWS root account console login, level 12](aws-root-login-alert-100200.png)

## Custom rule loaded in the live manager

Rule 100200 (AWS root console login, level 12) as Wazuh lists it: loaded from `home_soc_detections.xml`, a child of 80253, MITRE T1078.004. This shows the rule definition, not an alert; the live test result (a root login caught about 7 minutes later) is in [docs/05-cloudtrail.md](../05-cloudtrail.md).

![Rule 100200 in the Wazuh rules view](rule-100200-loaded.png)

## Still to add

- [ ] `nmap -Pn -p 22` against both servers from outside the tailnet
- [ ] Walkthrough video (2-3 min): live brute-force test → dashboard → Discord
