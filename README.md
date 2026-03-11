# SOC Detection & Incident Response Lab

A home lab project simulating a real-world Security Operations Center (SOC) environment using **Wazuh SIEM**, a Windows endpoint, and Kali Linux as an attacker machine — all running on Oracle VirtualBox in an isolated network.

The goal of this project is to validate that the SIEM environment, network, and log collection pipeline are fully operational, and to demonstrate detection of common attacker techniques using custom rules.

---

## 📋 Table of Contents

- [Overview](#overview)
- [Lab Architecture](#lab-architecture)
- [Tools & Technologies](#tools--technologies)
- [Project Objectives](#project-objectives)
- [Setup Summary](#setup-summary)
- [Detection Engineering](#detection-engineering)
- [Attack Simulation](#attack-simulation)
- [SMB Attack with Metasploit](#smb-attack-with-metasploit)
- [Results](#results)
- [MITRE ATT&CK Coverage](#mitre-attck-coverage)
- [Skills Demonstrated](#skills-demonstrated)
- [Report](#report)

---

## Overview

This project builds a functional SOC monitoring lab from scratch. A Windows machine runs the **Wazuh Agent** and acts as the monitored endpoint. A **Kali Linux** machine performs controlled attack simulations. All telemetry flows into the **Wazuh SIEM Server** (Ubuntu), where custom detection rules fire alerts in real time.

The scope is intentionally focused: validate that the SIEM infrastructure works end-to-end. Once confirmed, additional attack scenarios can be layered on top — but deep exploitation is out of scope for this engagement.

---

## Lab Architecture

```
┌─────────────────────────────────────────────────────┐
│           Host-Only Network: 192.168.56.0/24        │
│                                                     │
│  ┌──────────────┐        ┌──────────────────────┐   │
│  │  Kali Linux  │──────▶│  Windows Endpoint    │   │
│  │  (Attacker)  │ attack │  WIN10-FINANCE        │   │
│  │ 192.168.56.2 │        │  192.168.56.4        │   │
│  └──────────────┘        │  [Wazuh Agent]       │   │
│                          └──────────┬───────────┘   │
│                                     │ logs (AES-256) │
│                          ┌──────────▼───────────┐   │
│                          │  Wazuh SIEM Server   │   │
│                          │  Ubuntu 22.04 LTS    │   │
│                          │  192.168.56.10       │   │
│                          │  [Manager+Indexer    │   │
│                          │   +Dashboard]        │   │
│                          └──────────────────────┘   │
└─────────────────────────────────────────────────────┘
```

| Role | OS | IP Address | Purpose |
|------|-----|-----------|---------|
| SIEM Server | Ubuntu Server 22.04 LTS | 192.168.56.10 | Log analysis, alerting, dashboard |
| Windows Endpoint | Windows 10/11 | 192.168.56.4 | Monitored victim machine (Wazuh Agent) |
| Attacker Machine | Kali Linux 2024 | 192.168.56.2 | Offensive simulation |

---

## Tools & Technologies

| Tool | Category | Role |
|------|----------|------|
| **Wazuh SIEM** | SIEM Platform | Central log collection, rule-based detection, alerting, dashboard |
| **Kali Linux 2024** | Attacker OS | Offensive simulation — recon commands, Metasploit |
| **Windows 10/11** | Victim Endpoint | Monitored endpoint generating Windows Security Event Logs |
| **Ubuntu Server 22.04** | Host OS (SIEM) | Runs Wazuh Manager, Indexer, and Dashboard |
| **Oracle VirtualBox** | Hypervisor | Provisions and isolates all virtual machines |
| **Metasploit Framework** | Exploit Framework | SMB exploit simulation (psexec module) |
| **Sysmon** *(optional)* | Telemetry Agent | Richer process, network, and file event data |

---

## Project Objectives

- [x] Deploy a fully functional SIEM using Wazuh on Ubuntu Server
- [x] Integrate a Windows endpoint as a monitored agent with real-time log forwarding
- [x] Configure Windows audit policies for process creation, command-line, and PowerShell logging
- [x] Engineer custom Wazuh detection rules for reconnaissance and privilege enumeration
- [x] Execute a structured attack simulation from Kali Linux
- [x] Investigate SIEM-generated alerts and reconstruct the attack timeline
- [x] Simulate an SMB-based exploit using Metasploit and verify SIEM detection

---

## Setup Summary

### 1. Wazuh SIEM Server (Ubuntu 22.04)

Install Wazuh using the official installation assistant — this provisions the Manager, Indexer, and Dashboard in one workflow:

```bash
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
bash wazuh-install.sh -a
```

Access the dashboard at `https://192.168.56.10` after installation.

### 2. Wazuh Agent (Windows Endpoint)

Download the Wazuh Agent MSI from the official repository and install, pointing it at the SIEM server:

```powershell
.\wazuh-agent.msi WAZUH_MANAGER="192.168.56.10"
NET START WazuhSvc
```

Confirm the agent appears as **Active** in the Wazuh Dashboard under **Agents**.

### 3. Windows Audit Policy

Enable the following via Group Policy (`gpedit.msc`) to maximise log coverage:

| Policy | Event ID | Value |
|--------|----------|-------|
| Audit Process Creation | 4688 | Success |
| Include command line in process creation events | — | Enabled |
| PowerShell Script Block Logging | 4104 | Enabled |
| Audit Account Management | 4720, 4732 | Success |
| Audit Logon Events | 4624, 4625 | Success & Failure |

---

## Detection Engineering

Custom rules are placed in `/var/ossec/etc/rules/local_rules.xml` on the Wazuh Manager.

### Reconnaissance Detection (Rule 100001 — Level 10 High)

Fires when common discovery commands are run on the endpoint:

```xml
<group name="windows_reconnaissance,">
  <rule id="100001" level="10">
    <if_group>windows</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">
      (?i)(whoami|ipconfig|systeminfo|hostname|net user)
    </field>
    <description>Reconnaissance command detected: $(win.eventdata.commandLine)</description>
    <mitre>
      <id>T1033</id>
      <id>T1016</id>
      <id>T1082</id>
    </mitre>
  </rule>
</group>
```

### Privilege Enumeration Detection (Rule 100002 — Level 10 High)

```xml
<rule id="100002" level="10">
  <if_group>windows</if_group>
  <field name="win.eventdata.commandLine" type="pcre2">
    (?i)(whoami\s+/priv|whoami\s+/groups|net\s+localgroup\s+administrators)
  </field>
  <description>Privilege enumeration detected: $(win.eventdata.commandLine)</description>
  <mitre>
    <id>T1069.001</id>
  </mitre>
</rule>
```

---

## Attack Simulation

All commands were executed from an elevated command prompt on the Windows endpoint to simulate a post-compromise attacker.

| # | Command | ATT&CK Technique | Alert Generated |
|---|---------|-----------------|----------------|
| 1 | `whoami` | T1033 — System Owner/User Discovery | Reconnaissance Alert (Level 10) |
| 2 | `whoami /priv` | T1069 — Permission Groups Discovery | Privilege Enumeration Alert |
| 3 | `net user attacker2 /add` | T1136.001 — Create Local Account | User Account Created (Critical) |
| 4 | `powershell Get-Process` | T1059.001 — PowerShell Execution | PowerShell Execution Alert |

### Attack Timeline

| Time | Action | Phase | Alert Level |
|------|--------|-------|------------|
| 14:40:03 | `whoami` | Discovery | HIGH (10) |
| 14:41:07 | `whoami /priv` | Privilege Enumeration | HIGH (10) |
| 14:41:35 | `net user attacker2 /add` | Persistence | CRITICAL (12) |
| 14:42:11 | `powershell Get-Process` | Execution | HIGH (10) |

Total attack duration: **~2 minutes** — all 4 techniques detected in real time.

---

## SMB Attack with Metasploit

An SMB-based exploit was attempted using the `exploit/windows/smb/psexec` module against the Windows Endpoint to test whether the SIEM could detect more sophisticated connection attempts.

```bash
msfconsole
use exploit/windows/smb/psexec
set RHOSTS 192.168.56.4
set SMBUser Lab
set SMBPass windows
set RPORT 445
run
```

The exploit returned `STATUS_ACCESS_DENIED` — the endpoint blocked the session. However, the connection attempt generated a rich set of Windows Security Events (authentication attempts, service creation events, logon events) that Wazuh successfully captured and alerted on, confirming the SIEM detects even failed exploit attempts.

---

## Results

| Objective | Status |
|-----------|--------|
| SIEM deployed and operational | ✅ Achieved |
| Windows Endpoint integrated & forwarding logs | ✅ Achieved |
| Custom detection rules created and validated | ✅ Achieved |
| Attack simulation executed | ✅ Achieved |
| All alerts received by Wazuh SIEM | ✅ Achieved — 100% detection rate |
| Incident timeline reconstructed | ✅ Achieved |

**Detection rate: 4/4 simulated techniques detected (100%)**

---

## MITRE ATT&CK Coverage

| Tactic | Technique ID | Technique Name | Observed Behavior |
|--------|-------------|----------------|-------------------|
| Discovery | T1033 | System Owner/User Discovery | `whoami` identified user context |
| Discovery | T1016 | System Network Config Discovery | `ipconfig` enumerated network adapters |
| Discovery | T1082 | System Information Discovery | `systeminfo` gathered OS and hardware info |
| Discovery | T1069.001 | Local Groups Discovery | `whoami /priv` revealed token privileges |
| Persistence | T1136.001 | Create Local Account | `net user attacker2 /add` created backdoor account |
| Execution | T1059.001 | PowerShell | `Get-Process` enumerated running processes |

---

## Skills Demonstrated

- **SIEM Administration** — Full deployment and configuration of Wazuh (Manager, Indexer, Dashboard)
- **Endpoint Monitoring** — Agent installation, registration, and real-time log forwarding verification
- **Detection Engineering** — Custom XML-based Wazuh rules for reconnaissance and privilege enumeration
- **Red Team Simulation** — Structured adversarial simulation aligned with MITRE ATT&CK
- **Log Analysis** — Windows Security Event Log analysis and alert correlation
- **Incident Response** — End-to-end triage from alert review through timeline reconstruction
- **Network Configuration** — Isolated VirtualBox host-only networking for safe lab operation

---

## Report

A full technical report documenting the lab setup, screenshots, detection results, and incident investigation is included in this repository as `SOC_Detection_Lab_Report.pdf`.

---

> **Disclaimer:** This project is conducted entirely within an isolated virtual lab environment for educational purposes. All attack simulations are performed against machines I own and control. No real systems were targeted.
