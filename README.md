# SSH Brute Force Detector

![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white)![Ubuntu](https://img.shields.io/badge/Linux-Ubuntu%2024.04-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)![SOC](https://img.shields.io/badge/Focus-SOC%20%7C%20Blue%20Team-1B1F23?style=for-the-badge)![Status](https://img.shields.io/badge/Status-Functional-2EA44F?style=for-the-badge)

**Detection engineering for SSH brute-force attacks.**  
A practical Blue Team tool that turns authentication logs into actionable alerts.

[Overview](#overview) • [Why this matters](#why-this-matters) • [How it works](#how-it-works) • [MITRE ATT&CK](#mitre-attck-mapping) • [Getting started](#getting-started) • [Author](#author)

---



## Overview

SSH brute-force is still one of the most common **initial access** techniques against Linux servers. This project is a focused detection tool that:

- Reads the Linux authentication log (`/var/log/auth.log`)
- Extracts failed SSH password attempts and source IPs
- Groups activity by attacker IP
- Applies a configurable threshold and time window
- Raises a clear alert when the pattern matches a brute-force campaign

It was built as a **SOC / Blue Team portfolio project**, with direct relevance to environments that protect critical infrastructure — including **banks, fintechs and regulated financial services**.

This is not a CTF write-up. It is a working detector, tested against real failed-login telemetry generated in a controlled lab.

---



## Why this matters

In a Security Operations Center, value is not “I know Python”.  
Value is: **I can turn raw logs into a detection**.

This project demonstrates:


| Skill                  | What this repo proves                                            |
| ---------------------- | ---------------------------------------------------------------- |
| Log analysis           | Parsing real `auth.log` lines from Ubuntu 24.04                  |
| Detection engineering  | Threshold + time-window logic (the same idea used in SIEM rules) |
| Authentication attacks | Recognition of SSH brute-force as an initial-access technique    |
| SOC mindset            | Alerting with IP, volume and last-seen timestamp                 |
| Documentation          | A recruiter can understand the detection in under 60 seconds     |


Brute-force against SSH remains cheap, noisy and effective. Detecting it early is a baseline control in any mature Blue Team — and a non-negotiable control in financial environments.

---



## Example output

```
=== Detector de Força Bruta SSH ===

[ALERTA] Possível ataque de força bruta detectado!
IP de origem : 192.168.64.1
Tentativas   : 13
Última       : 2026-08-24 12:21:12
--------------------------------------------------

```

What the analyst gets immediately:

- **Who** — source IP
- **How much** — number of failed attempts in the window
- **When** — timestamp of the last attempt

That is the minimum viable alert for triage.

![Detector alert output](screenshots/detector-alert.png)

![Failed SSH logins in auth.log](screenshots/auth-log.png)

> Lab IPs (`192.168.x.x`) are private RFC1918 addresses from an isolated VM network. They do not identify a public internet host. Screenshots are cropped terminal captures only.

---



## How it works

```
┌─────────────────────┐
│  /var/log/auth.log  │
│  (OpenSSH / PAM)    │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│  Regex extraction   │
│  user + source IP   │
│  + ISO-8601 time    │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│  Group by IP        │
│  Sliding time window│
│  Threshold check    │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│  ALERT              │
│  IP / count / last  │
└─────────────────────┘

```



### Detection logic

1. Open `/var/log/auth.log`
2. Match lines containing `Failed password`
3. Capture username (valid or `invalid user`), source IPv4 and timestamp (Ubuntu 24.04 ISO-8601)
4. Bucket events by source IP
5. Keep only events inside `TIME_WINDOW`
6. If `count >= THRESHOLD` → raise alert

This is the same mental model used later in **Wazuh**, **Elastic** or **Splunk** custom rules. The Python script is the proof of logic before it becomes a SIEM rule.

### Log lines the detector understands

```
Failed password for ubuntu from 192.168.64.1 port 49162 ssh2
Failed password for invalid user ubuntufalso from 192.168.64.1 port 49163 ssh2

```

Ubuntu 24.04 timestamps look like:

```
2026-08-24T12:13:32.079544+00:00

```

The parser uses `datetime.fromisoformat()` so it works with the current log format, not only the legacy `Aug 24 12:13:32` style.

---



## MITRE ATT&CK mapping


| ID                                                          | Technique            | How this project relates                       |
| ----------------------------------------------------------- | -------------------- | ---------------------------------------------- |
| [T1110](https://attack.mitre.org/techniques/T1110/)         | Brute Force          | Core detection target                          |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing    | Repeated failed passwords against a valid user |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Password Spraying    | Same pattern, different username strategy      |
| [T1078](https://attack.mitre.org/techniques/T1078/)         | Valid Accounts       | Successful brute-force would lead here         |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | Remote Services: SSH | Protocol under monitoring                      |


Mapping detections to ATT&CK is how a junior analyst starts speaking the same language as a SOC.

---



## Key features

- Detects failed SSH password attempts
- Handles valid users **and** invalid usernames
- Groups attempts by source IP
- Configurable threshold and time window
- Compatible with Ubuntu 24.04 ISO-8601 logs
- Pure Python 3 — **zero external dependencies**
- Clear, analyst-friendly alert output

---



## Tech stack


| Layer     | Choice                      | Why                                                                  |
| --------- | --------------------------- | -------------------------------------------------------------------- |
| Language  | Python 3.9+                 | Available by default on the analyst workstation and on Linux servers |
| OS        | Ubuntu Server 24.04 (ARM64) | Realistic server target; current log format                          |
| Service   | OpenSSH                     | The actual attack surface                                            |
| Lab       | UTM on Apple Silicon        | Isolated, reproducible environment                                   |
| Detection | Regex + time window         | Same idea as a SIEM correlation rule                                 |


No frameworks. No black boxes. Every line of the detector is readable in one sitting.

---



## Project structure

```
ssh-bruteforce-detector/
├── ssh_bruteforce_detector.py
├── README.md
├── screenshots/
│   ├── auth-log.png
│   └── detector-alert.png
└── docs/
    └── lab-setup.md

```


| File                             | Purpose                                 |
| -------------------------------- | --------------------------------------- |
| `ssh_bruteforce_detector.py`     | Detection engine                        |
| `README.md`                      | This document                           |
| `screenshots/auth-log.png`       | Evidence of failed logins in `auth.log` |
| `screenshots/detector-alert.png` | Evidence of the alert firing            |
| `docs/lab-setup.md`              | How the lab was built                   |


---



## Getting started



### Requirements

- Linux host or VM with `/var/log/auth.log`
- Python 3.9+
- Permission to read the authentication log (`sudo`)



### Run

```
sudo python3 ssh_bruteforce_detector.py

```

Root (or equivalent) is required because `/var/log/auth.log` is not world-readable. That is expected and correct.

### Configuration

At the top of `ssh_bruteforce_detector.py`:

```
THRESHOLD = 5          # failed attempts required to alert
TIME_WINDOW = 15       # minutes
LOG_FILE = "/var/log/auth.log"

```


| Variable      | Meaning                                             | Suggested starting point |
| ------------- | --------------------------------------------------- | ------------------------ |
| `THRESHOLD`   | How many failures from the same IP trigger an alert | `5`                      |
| `TIME_WINDOW` | How far back to count those failures                | `15` minutes             |
| `LOG_FILE`    | Path to the authentication log                      | `/var/log/auth.log`      |


Tuning is part of detection engineering: too low = noise, too high = missed attacks.

---



## Lab notes (how this was validated)

The detector was validated in a dedicated Ubuntu Server 24.04 VM:

1. OpenSSH installed and password authentication enabled
2. Failed logins generated from the host (`ssh user@vm-ip` with wrong passwords)
3. Events confirmed in `/var/log/auth.log`
4. Detector executed with `sudo python3 ssh_bruteforce_detector.py`
5. Alert produced for a lab source IP with multiple failed attempts

This is the SOC loop in miniature:

**generate telemetry → observe the log → write detection → fire alert → document evidence.**

---



## Limitations (on purpose)

A good analyst documents what the tool **does not** do.

- It is a **batch** detector, not a daemon (yet)
- It does not block IPs automatically
- It currently focuses on IPv4 `Failed password` lines
- It does not replace a SIEM
- Time-window accuracy depends on host clock / timezone alignment

These are intentional scope choices for a first detection project — not accidents.

---



## Roadmap

- [ ] Continuous / real-time follow mode (`tail -F` style)
- [ ] JSON output for SIEM ingestion
- [ ] Wazuh custom rule equivalent of this logic
- [ ] Optional iptables / nftables response
- [ ] Email / webhook alerting
- [ ] Support for journald (`journalctl -u ssh`) as an input
- [ ] IPv6 source addresses
- [ ] Unit tests with sample log fixtures

The natural next evolution is **the same detection, expressed as a Wazuh rule**. That is how a Python prototype becomes production SOC content.

---



## Security and ethics

This repository is a **defensive** tool.

- Use it only on systems you own or are authorized to monitor
- Do not use the lab procedure against third-party hosts
- Failed-login generation in this project was performed inside an isolated local VM

Detection engineering is about protecting systems. That is the only intended use.

---



## Author

**Maria Júlia Dantas**  
SOC / Blue Team · Cybersecurity for the financial sector

Building practical detections, not just completing labs.

- LinkedIn: `https://linkedin.com/in/mariajuliadma`
- GitHub: `https://github.com/mariajuliadantas`

---

Built with purpose. Focused on real-world detection.