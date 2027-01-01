# 9. Wazuh on AWS

Since January 2027 my Wazuh runs on its own EC2 server instead of the box at home. Nothing on the internet can connect to it: agents, the dashboard and SSH all come in over Tailscale.

The code is in my infrastructure repo, [SandeepCloud-IAC](https://github.com/pokharelsandeep333-commits/SandeepCloud-IAC), so this page explains the choices and links to the files:

| Part | Where |
|---|---|
| The server, network and running hours (Terraform), with every build step | [envs/aws-wazuh](https://github.com/pokharelsandeep333-commits/SandeepCloud-IAC/tree/main/envs/aws-wazuh) |
| Compose file, setup script, health check | [server/wazuh](https://github.com/pokharelsandeep333-commits/SandeepCloud-IAC/tree/main/server/wazuh) |
| Backup and restore | [server/backup](https://github.com/pokharelsandeep333-commits/SandeepCloud-IAC/tree/main/server/backup), [server/provision/restore.sh](https://github.com/pokharelsandeep333-commits/SandeepCloud-IAC/blob/main/server/provision/restore.sh) |

The rules, tests and agent setup in this repo work the same in both places.

## Home or cloud

In October I ruled out AWS because of the price ([01](01-tailscale.md)). What changed is that I had credits to use, and that a server that runs part of the day costs less than half.

| | At home ([02](02-wazuh-deploy.md)) | On AWS |
|---|---|---|
| Cost | Electricity | About $78 a month day and night, about $35 at 10 hours a day (us-east-2, January 2027) |
| Watches | All day | Only while it runs |
| If the house loses power or internet | The SIEM is gone too | Keeps running, and sees the home agents drop |
| Rebuild | By hand, or move the volumes ([07](07-watcher-and-migration.md)) | Terraform, a setup script and a restore |

Ten hours a day is a real gap. Nothing alerts while the server is off, and agents only hold on to a limited number of events. If you can pay for it, run it day and night.

## The server

| Choice | Why |
|---|---|
| `m7i-flex.large`: 2 vCPU, 8 GB | Wazuh asks for 8 GB. It uses about 3 GB with three agents |
| 60 GB gp3, encrypted | The vulnerability feed settles at about 15 GB but needs over 30 GB free the first time |
| Security group with **no inbound rules** | Tailscale only needs outbound traffic |
| First login through Session Manager, then Tailscale SSH | No key file, and port 22 never opens |
| IMDSv2 with a hop limit of 1 | Containers can't reach the server's role |
| A role with Session Manager and nothing else | A hacked SIEM can't touch the rest of the account |
| No secrets in Terraform | They would end up in its state. A setup script asks for them on the server |

Set an AWS budget before you build. It counts the cost **before** credits, so a low limit goes off in the first week even though you pay nothing.

## What differs from the home compose file

- Only 1514 is published. The API, the indexer and enrollment (1515) stay inside Docker's network.
- The dashboard listens on `127.0.0.1` and Tailscale Serve puts it on the tailnet with a real certificate: `tailscale serve --bg --https=443 https+insecure://127.0.0.1:10443`. No SSH tunnel needed.
- The three passwords come from a root-only `.env` file that the setup script writes. The published default passwords and the demo users never exist.
- The rule files are mounted from a git clone, so git is the master copy. After a change: pull, then recreate the manager.
- The containers are called `wazuh-manager`, `wazuh-indexer` and `wazuh-dashboard`. Use those names where the other pages say `single-node-wazuh.manager-1`.

The server has its own Tailscale tag ([policy](../tailscale/policy.hujson)). Agents reach it on 1514 and nothing else. The only thing it can reach on the tailnet itself is Uptime Kuma's port.

## Running hours

EventBridge Scheduler starts and stops the server. Its role may start and stop this one server and do nothing else. Check three things before you turn it on:

- Everything has to come back by itself: containers (`restart: always`), Tailscale, the health check. Mine was healthy a few minutes after its first scheduled start.
- A backup timer that falls in the off hours needs `Persistent=true`, so it runs at the next start.
- Whatever watches the server needs a maintenance window for the off hours, or it reports an outage every day.

## The health check

The [watcher](07-watcher-and-migration.md) ran next to Wazuh and sent its own Discord messages. This one is smaller, because Uptime Kuma now runs on a different server in a different cloud. Every 5 minutes it checks:

- the 3 containers and all 11 daemons
- that alerts reach the indexer
- that every expected agent is connected
- the dashboard and the disk

It reports to a Kuma push monitor, and Kuma tells Discord. If the whole server disappears, the reports stop and Kuma alerts by itself. It still restarts a manager that is up with no daemons running, once an hour at most.

## Backups, and proof that they work

Every day [restic](https://restic.net/) sends an encrypted backup to Cloudflare R2, outside AWS, in its own bucket with its own token. It holds the agent keys, rules, certificates, passwords, and every alert as JSON.

- **Skip the text copy of the alerts.** Wazuh writes each alert twice. The text version was about two thirds of the alert files, and the JSON has everything.
- **Skip the vulnerability feed.** It downloads again.

Before I trusted it, I destroyed the server and rebuilt it from the backup:

| Check | Result |
|---|---|
| Files restored | 99 of 99 |
| Same content | 98. The other is the API's user database, which the manager rewrites when it starts |
| Time for the restore | Under 3 minutes |
| From a new server to a working Wazuh | About 6.5 minutes |

**What a restore doesn't bring back:** the dashboard starts empty, because the indexer's database isn't in the backup. Older alerts are still there as files.

## Moving the agents

I built a new manager instead of moving the old one, so each agent needed a new key. Enrollment stayed closed the whole time:

1. Register the agent in the new manager by hand ([03](03-agents.md), "Enrolling without port 1515").
2. Put its key in the agent's `client.keys`. Pipe it over SSH so it's never shown.
3. Change `<address>` in the agent's `ossec.conf` and restart the agent.
4. Check that it's Active, trigger a harmless alert, and check again later. An agent can look Active for a while after it has stopped reporting.

Move one agent at a time, and keep the old manager until the new one has passed a restore. I deleted mine last, after one final backup.

## Problems I ran into

- **The dashboard opened with curl but not in Chrome** (`NXDOMAIN`). Troubleshooting [24](08-troubleshooting.md#network).
- **Kuma refused the health check's report with a 404.** I had paused its monitor for the rebuild and forgot to resume it.
- **A rebuild would have used old scripts.** The first boot clones the repo at a fixed commit, and mine pointed to one from before a change. Update that commit after every change to the server's files.

## Limits

- Two vCPUs are fewer than Wazuh recommends. Fine for three agents, not for many more.
- The credits end in the middle of 2027. The backup is outside AWS so that Wazuh can move again.
- I haven't measured how many events an agent keeps while the server is off.
