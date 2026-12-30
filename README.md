# Endpoint Threat Detection and Digital Forensics: Wazuh + Velociraptor Lab

Hands-on DFIR lab from the **PSEB Digital Security & Cybersecurity** training (Lahore).
I emulated three attacker behaviours in an isolated VM lab, **detected** them with Wazuh (SIEM/HIDS),
**investigated** them with Velociraptor (DFIR), and documented the evidence chain from alert to proof.

> **Scope:** isolated VMs only. All artifacts are benign and non-destructive. No live malware,
> backdoors or reverse shells. Lab credentials were intentionally weak and are not a security example.

## Lab environment

| Machine | Role |
|---|---|
| Windows 10 (`win10-victim`) | Victim endpoint: Wazuh agent + Velociraptor client |
| Windows 11 | Velociraptor server and analyst workstation |
| Wazuh 4.14 manager (OVA) | SIEM, rules and dashboard |
| Kali Linux | Test listener (ports 4444 and 8080) |

Tools: Wazuh 4.14, Velociraptor 0.77, VMware Workstation (NAT network).

## What I did

### Task 1: File-based threat
- Monitored `C:\Test` with **Wazuh realtime FIM**; the new file triggered **rule 554** (file added).
- Ran Velociraptor **FileFinder** and confirmed the **MD5/SHA1/SHA256 hashes match** the Wazuh alert.
- Linked a test TCP session to its process and destination using Velociraptor **Pslist** and **Netstat**.

![Wazuh FIM alert](screenshots/01-task1-wazuh-fim-file-added.png)
![Velociraptor hashes](screenshots/02-task1-velociraptor-filefinder-hashes.png)

### Task 2: Registry persistence (MITRE T1547.001)
- Added a benign value to the `Run` key; Wazuh raised registry integrity alerts (**750, 594, 598**).
- Velociraptor registry hunts and **StartupItems** gave value-level proof.
- Removed the value and verified the key was clean again.

![Registry alerts](screenshots/03-task2-wazuh-registry-persistence-alerts.png)

### Task 3: Fileless PowerShell (MITRE T1059.001)
- Enabled **Script Block Logging (Event 4104)** and Module Logging (4103), forwarded the
  `Microsoft-Windows-PowerShell/Operational` channel to Wazuh.
- Default rule 91816 fired first (generic discovery), so I wrote a **custom rule 100202** (level 10) for
  beacon-style indicators: [`detection-rules/local_rules_powershell.xml`](detection-rules/local_rules_powershell.xml).
- Used Velociraptor **EvtxHunter** to rebuild an observed vs inferred timeline and extract IOCs.

![Custom rule alert](screenshots/04-task3-custom-rule-100202-alert.png)
![Rule details](screenshots/05-task3-rule-100202-details-mitre-t1059-001.png)

## Key lessons
- An alert is a lead; endpoint forensics (hashes, PIDs, timestamps) turns it into evidence.
- In Wazuh, the **first matching sibling rule wins**: order and parent rules matter.
- **Duplicate rule IDs fail silently.** My first custom rules never fired because ID 100200 was already used.
- Registry FIM in Wazuh is scan-based, so value-level alerts are not guaranteed.

## Limitations (documented honestly)
- No live Metasploit payload; the Task 1 session was a harmless TCP connection.
- No per-value Wazuh alert for the Task 2 registry value (key-level change plus Velociraptor proof).
- About 1 second clock skew between endpoint and manager; Task 2 times are VM-clock times.

## MITRE ATT&CK mapping
| Task | Technique |
|---|---|
| 2 | T1547.001 Registry Run Keys / Startup Folder |
| 3 | T1059.001 PowerShell |
| 3 | T1082 System Information Discovery (default rule 91816) |

## Author
**Muhammad Ibrar** · BS Cyber Security, Riphah International University · Lahore, Pakistan
Trainer: Muhammad Moiz Ud Din Rafay, PSEB Digital Security & Cybersecurity LHR
