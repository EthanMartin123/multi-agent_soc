# Hooking the agents up to the Wazuh lab

Notes for Ethan (and any AI helping him). Read `README_DEMO.md` first to get the demo running as is.

## Ground rules

- **Work on a copy or a separate branch.** Jared's version must keep working as the fallback for Thursday.
- **Read-only access to Wazuh.** Use an account that can only read alerts and logs. No agent may change anything in the lab.
- **Keep the API key out of Git.** It goes in `.env`, which `.gitignore` already covers.
- **Cutoff:** if the live hookup isn't working by noon Thursday, we demo the hand-carried version: export one real alert as JSON and run `python soc_demo.py --alert that_file.json`.

## How the code is laid out

Everything is in `soc_demo.py`. There are three places where sample data comes in, and those are the only parts to change.

| What | Where in the code | Now | For the lab |
|---|---|---|---|
| **Alerts in** | `main()` reads files from `alerts/`, then calls `handle_alert(path, ...)` | Hand-written alerts in Wazuh format | New alerts from Wazuh (see options below) |
| **Related logs** | `tool_get_related_events(host)` | Reads `data/events.json` | Query Wazuh for events on that host within about 10 minutes of the alert |
| **Context lookups** | `tool_lookup_entity(name)` | Reads `data/assets.json` | Can stay as is for Thursday, or read from AD or inventory later |

Leave these alone: the agent prompts, `ALLOWED_TOOLS` (the per-agent tool limits), `run_agent()`, `check_triage()` (the evidence check), and the human approval step.

## The one rule the evidence check needs

Every event that `tool_get_related_events` returns must include an `event_ref` field with a unique ID. The triage agent cites these IDs, and `check_triage()` confirms each cited ID was really returned during that run. For Wazuh, use the alert or document `id` (or `_id` from the indexer) as the `event_ref`.

Each returned event should look like:

```json
{"event_ref": "1764584047.1203", "time": "...", "source": "Windows Security", "event_id": "4625", "summary": "short text the model can read"}
```

The `summary` can be Wazuh's `rule.description` plus the key fields from `data.win.eventdata`, or `full_log`. Keep it short to save tokens.

## Options for getting alerts in

**Option 1: read Wazuh's alerts file (simplest).** The Wazuh manager writes one JSON alert per line to `/var/ossec/logs/alerts/alerts.json`. Add a `--watch PATH` mode that reads new lines, keeps alerts at or above a level such as `rule.level >= 7`, saves each one to a temp file, and calls `handle_alert()` on it. `tool_get_related_events` can search the same file for other alerts with the same `agent.name` close in time.

**Option 2: query the Wazuh indexer API.** Poll the `wazuh-alerts-*` index for new alerts, and search it for related events by `agent.name` and time range. This is closer to the 499 design but needs credentials and certificate setup.

For Thursday, option 1 is the safer one.

## Demo flow if it works

1. Ethan runs the attack in the lab.
2. The alert appears in the Wazuh dashboard.
3. The watcher picks it up, and the manager and triage agents run live in the terminal.
4. Jared approves or rejects, and the case record is saved.

## Test before Thursday

- Run one real alert through `--alert` first. If that works, the input format is fine.
- Then test `--watch` with one attack run.
- Check the case record in `cases/`: evidence should show `[verified]`, and the audit log should list only allowed tools.
