# SOC demo: manager + triage agents

This is our COMP/IT 491 proof of concept. A **manager agent** receives a security alert and hands it to a **triage agent**. Triage reads the related log events, looks up context, and decides how serious the alert is. The code then checks that every piece of evidence points to a real log event. Last, a **human analyst** approves or rejects the verdict, and everything is saved to a case record.

The three sample alerts are written in the same format as Wazuh alerts, so real alerts from the lab can replace them in COMP/IT 499.

| Alert | What it is | What triage should say |
|---|---|---|
| ALERT-001 | 38 failed logins, then a successful login | Real attack, high, escalate |
| ALERT-002 | Encoded PowerShell from the nightly backup job | False alarm, low, close |
| ALERT-003 | Unapproved remote tool installed late at night by an admin | Unclear, medium, escalate |

---

## Setup (one time)

You need Python 3.9 or newer, about 10 minutes, and your Claude API key.

### 1. Check for Python

**Mac:** open **Terminal** and run:
```
python3 --version
```

**Windows:** open **Command Prompt** (press the Windows key, type `cmd`) and run:
```
py --version
```

If you see `Python 3.9` or higher, skip to step 2. If not, install Python from **python.org/downloads**. On Windows, check the box **"Add python.exe to PATH"** on the first screen of the installer.

### 2. Go to the demo folder

Unzip the `soc_demo` folder somewhere easy, like your Desktop. Then:

**Mac:**
```
cd ~/Desktop/soc_demo
```

**Windows:**
```
cd %USERPROFILE%\Desktop\soc_demo
```

If Windows says the path isn't found, your Desktop is probably in OneDrive. Try `cd %USERPROFILE%\OneDrive\Desktop\soc_demo` instead.

### 3. Install the one package it needs

**Mac:**
```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows (Command Prompt, not PowerShell):**
```
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

You'll see `(.venv)` at the start of the line when it worked. Each time you open a new terminal later, run the second line again (`source .venv/bin/activate` or `.venv\Scripts\activate`) before running the demo.

### 4. Add your API key

**Mac:**
```
cp .env.example .env
open -e .env
```

**Windows:**
```
copy .env.example .env
notepad .env
```

Replace `paste-your-key-here` with your key (it starts with `sk-ant-`), save, and close. The `.env` file is listed in `.gitignore`, so it never goes to GitHub.

---

## Running it

Use `python3` on Mac and `py` on Windows. Inside the `.venv`, plain `python` works on both.

| Command | What it does |
|---|---|
| `python soc_demo.py` | Shows a menu, you pick one alert |
| `python soc_demo.py --all` | Runs all three alerts in a row |
| `python soc_demo.py --demo` | Runs without an API key, using saved answers |
| `python soc_demo.py --guardrail-test` | Shows the safety checks catching problems (see below) |
| `python soc_demo.py --model claude-haiku-5-5` | Uses a cheaper, faster model |

At the end of each alert, it asks you to **approve** or **reject** the verdict. If you reject, type a short reason. The case is saved in the `cases/` folder as a JSON file.

### What the guardrail test shows

This is a **fault-injection test**. In normal runs the agents follow their instructions, so to prove the safety checks work, the code plants two problems on purpose. Run `python soc_demo.py --guardrail-test` and pick alert 1.

1. **A blocked tool call.** The code adds a call to `isolate_host`, a tool only the future Response agent may use. It shows `[BLOCKED] (fault-injection test)` and is logged as not allowed.
2. **A made-up claim.** The code adds fake evidence (`EVT-9999`) to the verdict. The evidence check marks it `[NOT FOUND]`, the case is flagged, and the manager warns the analyst.

This shows the limits are enforced by plain code that doesn't trust the AI, not just asked for in its instructions. Say it that way in the presentation: it's a test of the checks, not the AI misbehaving on its own.

**What the evidence check does and doesn't do:** it confirms every event the agent cites is one it really looked at. It doesn't check whether the agent's reasoning is right. That's why a human still makes the final call.

---

## What's in each case record

Each file in `cases/` holds:

- `alert`: the original alert
- `manager`: the handoff note and the manager's summary for the analyst
- `triage`: the verdict, severity, priority, evidence, and what still needs checking
- `evidence_check`: whether every cited event was real, plus any format problems
- `human_decision`: approve or reject, the reason, and the time
- `audit_log`: every tool each agent used, and whether it was allowed
- `metrics`: tokens and response time for every AI call

The metrics feed the COMP/IT 499 comparison between one general agent and the agent team.

---

## Cost

Each alert makes about 5 or 6 AI calls and uses about 10,000 tokens. With $5 of credit, that's a few cents per alert. Running all three alerts many times while practicing costs well under $1.

---

## If something goes wrong

| Problem | Fix |
|---|---|
| "No API key found, so running in DEMO MODE" | The `.env` file is missing or still says `paste-your-key-here`. Redo step 4. |
| "Your API key was rejected" | Copy the key again from the Claude Console. Make sure there are no spaces. |
| "Could not reach the Claude API" | Check your internet. On demo day, `--demo` works offline. |
| "The model name was not found" | Add `--model claude-haiku-5-5`. |
| `python` / `py` not found | Reinstall Python. On Windows, check "Add python.exe to PATH". |
| Windows: activate is blocked | You're in PowerShell. Open Command Prompt (`cmd`) instead. |

---

## How this connects to the full project

| | This demo (491) | Full system (499) |
|---|---|---|
| Alerts | 3 sample alerts in Wazuh format | Real alerts from the lab through Wazuh |
| Agents | Manager + Triage | Manager + Triage + Investigation + Response |
| Human approval | Approve or reject the triage verdict | Approve or reject the recommended response |
| Framework | Plain Python with the Claude API | OpenClaw, in Docker |
| Comparison | Not yet | Agent team vs. one general agent vs. Sigma rules |
