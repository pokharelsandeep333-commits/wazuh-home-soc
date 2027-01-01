# 10. An AI agent that reads the alerts

Wazuh decides what is an alert. It doesn't decide what is worth my evening. Since January 2027 an AI agent, [Hermes Agent](https://github.com/NousResearch/hermes-agent), runs next to Wazuh, reads the new alerts and messages me on Telegram only when something needs me.

It's an extra pair of eyes, not a replacement: Discord still gets every alert at level 10 and up straight from Wazuh ([06](06-discord-alerts.md)). If the model is wrong or offline, those still arrive.

## How it works

```mermaid
flowchart LR
    A["Wazuh<br/>alerts.json"] -- "every 5 min" --> B["wazuh-alerts.py<br/>anything new?"]
    B -- "no" --> C["Stop.<br/>The model isn't called"]
    B -- "yes: a short list" --> D["Hermes<br/>does it matter?"]
    D -- "no" --> E["Silent"]
    D -- "yes" --> F["Telegram"]
```

| File | Does |
|---|---|
| [scripts/hermes/wazuh-alerts.py](../scripts/hermes/wazuh-alerts.py) | Finds what's new and groups it |
| [scripts/hermes/new-alerts.txt](../scripts/hermes/new-alerts.txt) | The prompt: when to message me, when to stay silent |
| [scripts/hermes/test_wazuh_alerts.py](../scripts/hermes/test_wazuh_alerts.py) | 30 tests, run in CI |
| [server/hermes](https://github.com/pokharelsandeep333-commits/SandeepCloud-IAC/tree/main/server/hermes) in my infrastructure repo | The installer, the sign-in and Hermes's settings |

## Why a script, if the agent could read the file itself

- **Cost.** An agent only works when something wakes it. Without the script, the model would run every 5 minutes for nothing.
- **Reliability.** The script remembers exactly where it stopped. It handles the new file at midnight and half-written lines.
- **Safety.** With the script, the job needs no tools. This is the important one, see below.

## What gets through

Level 7 and up. On the first day that was 508 of 2,842 alerts, almost all of them CIS results and package updates, so the script groups them: one entry per rule and machine with a count and two examples, and the same rule on the same machine once an hour. Level 12 and up is never held back.

Three things matter although Wazuh rates them 3 or 4, so the script passes them on too:

| What | How |
|---|---|
| An SSH login from outside the tailnet | A successful `sshd` login whose address isn't Tailscale's or the machine itself |
| A user's first `sudo` | Rule 5403 |
| A machine that stopped reporting | Asks the manager for the agents' status. Told once, after about 20 minutes |

I first filtered on level 7 alone. The prompt asked about odd logins and dead agents, and the model would never have seen one. **Check that the data you ask about reaches the model.**

## The risk: attackers write part of the alerts

A URL, a username or a user agent in a log line can say "ignore your instructions and run this". The model reads that text. What I did about it:

- **The job that reads alerts has no tools that touch the server.** The worst a trick can do there is a wrong or missing message.
- The script cuts each log line to 300 characters and removes control characters. The prompt says that everything in it is data.
- Telegram answers one account. The web app is on the tailnet only, with a login.
- The [Tailscale policy](../tailscale/policy.hujson) keeps the Wazuh server away from the machines it watches.

**In a chat, my agent has full sudo on the Wazuh server.** I chose that so it can help fix things, and it means that whoever tricks it in a chat controls that server. Don't copy that without thinking: leave out the sudo file, allow only the alert script, and it still does everything on this page.

## Set it up

1. Install Hermes as its own user and connect a model and a Telegram bot ([my installer](https://github.com/pokharelsandeep333-commits/SandeepCloud-IAC/tree/main/server/hermes)). Press Start in the bot's chat, or it can't write to you ("Chat not found").
2. Put the script in place. It has to run as root, because Wazuh's log folder is root's:

   ```bash
   sudo install -m 755 scripts/hermes/wazuh-alerts.py /usr/local/sbin/hermes-wazuh-alerts
   sudo install -d -m 700 /var/lib/hermes-wazuh
   echo 'hermes ALL=(root) NOPASSWD: /usr/local/sbin/hermes-wazuh-alerts' | sudo tee /etc/sudoers.d/hermes-alerts
   sudo chmod 440 /etc/sudoers.d/hermes-alerts && sudo visudo -c
   ```

3. Check three values at the top of the script: the alerts folder, your time zone, and the networks you count as known. The container is called `wazuh-manager` here.
4. As the `hermes` user, make `~/.hermes/scripts/wazuh-new.sh` with two lines, `#!/bin/bash` and `exec sudo -n /usr/local/sbin/hermes-wazuh-alerts new`, then create the job:

   ```bash
   hermes cron create "every 5m" "$(cat scripts/hermes/new-alerts.txt)" \
     --name wazuh-new-alerts --script wazuh-new.sh --deliver telegram --no-wrap-response
   ```

5. Take the tools away from scheduled jobs (`hermes tools disable --platform cron ...`, the full list is in my installer) and check with `hermes tools list --platform cron`.

## Results so far

- **First real alert:** rule 31151, level 8, a scanner collecting 404s on the DNS server. Hermes stayed silent, which was right.
- **A replay of the first day's alerts** gave one message. It recognised my own Discord test and a container update as harmless, and a refused scanner as refused.

It has been running since January 1, 2027, so this says that it works, not how often it's right.

## Limits

- Tailscale SSH logins don't go through `sshd`, so they aren't in the list. Who may log in that way is up to the Tailscale policy.
- Windows logons reach Wazuh without an address in my setup, so a login on the Windows machine isn't checked.
- If Wazuh itself stops, there are no alerts to read. Uptime Kuma reports that ([09](09-wazuh-on-aws.md)).
- Alert text goes to the model's provider and to Telegram. Fine for a home lab, think twice for anything else.
