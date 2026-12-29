# PETER CNI GUARD
### Hybrid Cyber and Disinformation Attack on a UK Nuclear Plant: simulated incident analysis and defensive automation

![Bash](https://img.shields.io/badge/Bash-4%2B-4EAA25?logo=gnubash&logoColor=white)
![tshark](https://img.shields.io/badge/Wireshark-tshark-1679A7?logo=wireshark&logoColor=white)
![nftables](https://img.shields.io/badge/Firewall-nftables-orange)
![Kali Linux](https://img.shields.io/badge/Tested%20on-Kali%20Linux-557C94?logo=kalilinux&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20for%20ICS-red)

> **⚠️ Simulated scenario.** This is MSc coursework based on a **fictional** incident. The packet capture is synthetic, and the "Riverdale" alerts are assignment evidence. **Sizewell B was not attacked.** The analysis methods and the tool are real.

---

## Overview

A state-aligned adversary runs a **hybrid campaign** against a UK pressurised-water reactor (based on Sizewell B, Suffolk):

- **Cyber intrusion (CNO).** A noisy Day 1 port scan and SYN flood both fail. On Day 2, a quiet phishing breach leads to a fake-TLS C2 channel, an SMB sweep and unauthorised Modbus reads against the SCADA master.
- **Disinformation (PsyOps).** Seven AI-generated "radiation emergency" images and a video are designed to cause panic and push operators towards a precautionary shutdown.

This repository contains my **incident report** and **`peter_cni_guard.sh`**, a bash tool that detects the attack from the packet capture and generates (and optionally applies) an nftables containment ruleset that is **safe for operational technology (OT)**.

**Main lesson:** the defenders won the visible battle on Day 1 and lost the quiet one on Day 2. Strong perimeter controls created false confidence.

### Attack chain

![Two-day attack chain](figures/attack_chain_timeline.png)
*Two-day attack chain reconstructed from the capture (drawn in draw.io). Dashed blue items are assessed disinformation timings.*

![As-found topology and attack path](figures/attack_path_topology.png)
*As-found topology: a flat 10.50.0.0/24 network with IT and OT in one zone let one phished workstation reach the SCADA master.*

---

## What I did

| Area | Work |
|---|---|
| **Network forensics** | Analysed a two-day PCAP in Wireshark and tshark. Separated failed Day 1 attacks from the Day 2 breach. Decoded a fake-TLS beacon (a `16 03 03` record header followed by plaintext). Measured beacon periodicity: 599 intervals with a mean of 45.0 s, SD 2.37 s and CV 0.053. |
| **Disinformation analysis** | Verified seven synthetic media files using EXIF and C2PA Content Credentials (Adobe Inspect), checked them against real-world facts, and mapped the campaign's objectives (reflexive control). |
| **Incident response** | Built a correlated timeline, a containment and recovery plan (NIST SP 800-61r3, ISO/IEC 27035-1:2023) and a 5 Whys root-cause analysis. |
| **Defensive architecture** | Designed IEC 62443 zones and conduits, Purdue-model segmentation, zero trust (NIST SP 800-207), protocol-aware Modbus inspection and an OPSEC / counter-disinformation framework (RESIST 2, DISARM). |
| **Automation** | Wrote `peter_cni_guard.sh`: 7 detectors, IOC export, and generation of an nftables ruleset with a dry-run default and a dead-man rollback. |

---

## The tool: `peter_cni_guard.sh`

### Detections

| ID | Behaviour | Method | MITRE |
|---|---|---|---|
| D1 | TCP port scan | ≥ 100 distinct ports per src→dst, SYN-only; counts replies | T1595 |
| D2 | Distributed SYN flood | ≥ 500 SYNs from ≥ 50 sources per target and /24 | T1498.001 |
| D3 | Phishing via SMTP | `MAIL`/`RCPT` from untrusted external senders | T1566 |
| D4 | Payload delivery | ZIP / PE signatures in inbound payloads; flags cleartext HTTP on 443 | T1105 |
| D5 | Internal SMB sweep | One host SYN-probing ≥ 20 internal hosts on one port | T1018 / T1021.002 |
| D6 | C2 beaconing + fake TLS | Interval coefficient of variation ≤ 0.25 (Welford); invalid TLS handshake byte | T1071.001 / T1001.003 / T1041 |
| D7 | Rogue Modbus master / writes | MBAP parsed from raw payload; master/slave allow-list; write FCs 5/6/15/16 | T0846 / T0861 / T1692.001 |

### Containment ruleset (nftables)
1. **Safety first:** the authorised SCADA read-polling path (FC 1–4) is always allowed first.
2. **Modbus allow-list:** all other TCP/502 traffic, including every write function code, is logged and dropped.
3. **Blackhole:** external IOCs are blocked in both directions.
4. **Quarantine:** compromised internal hosts can reach only the SOC / forensics box.
5. **SYN-flood rate limit** on DMZ web ports.

### Safety design (OT context)
- **Dry run by default:** nothing changes unless you pass `--apply`.
- `--apply` requires **root**, an `nft -c` syntax check, and typed **`YES`** authorisation from the Incident Commander.
- The current ruleset is **backed up** before any change is applied.
- **Dead-man rollback** (`--rollback N`): the containment table removes itself after N seconds unless an operator cancels the rollback. A bad rule can't permanently lock operators out.
- Evidence directory set to `chmod 700`, with a **SHA-256** of the capture recorded for chain of custody.

---

## Quick start

**Requirements:** bash 4+, `tshark`, `awk`, `sort`; `nft` only for `--apply`.

```bash
sudo apt install tshark nftables
chmod +x peter_cni_guard.sh

# 1. Dry run on a capture (safe, changes nothing)
./peter_cni_guard.sh -r capture.pcap -o results

# 2. Apply containment with a 5-minute dead-man rollback
sudo ./peter_cni_guard.sh -r capture.pcap --apply --rollback 300

# 3. Live capture for 10 minutes, then analyse
sudo ./peter_cni_guard.sh -i eth0 -d 600

# Help
./peter_cni_guard.sh -h
```

### Tuning (environment variables, no need to edit the script)

```bash
SCAN_PORT_THRESHOLD=50 BEACON_MAX_CV=0.15 \
MODBUS_ALLOW="10.50.0.10>10.50.0.40" SOC_IP=10.50.0.250 \
./peter_cni_guard.sh -r capture.pcap
```

| Variable | Default | Meaning |
|---|---|---|
| `SCAN_PORT_THRESHOLD` | 100 | Distinct ports needed to flag a scan |
| `FLOOD_SYN_THRESHOLD` / `FLOOD_SRC_THRESHOLD` | 500 / 50 | SYNs and distinct sources needed to flag a flood |
| `SWEEP_HOST_THRESHOLD` | 20 | Internal hosts needed to flag a sweep |
| `BEACON_MIN_EVENTS` / `BEACON_MAX_CV` | 20 / 0.25 | Beacon sample size and maximum irregularity |
| `MODBUS_ALLOW` | `10.50.0.10>10.50.0.40` | Authorised `master>slave` pairs, comma-separated |
| `SOC_IP` | `10.50.0.250` | Host that keeps access to quarantined machines |
| `TRUSTED_MX` | *(empty)* | Trusted mail relay |

### Output

```
results/
├── actions.log          # timestamped log of every alert and action
├── iocs.csv             # indicators with first/last seen (UTC), counts, MITRE IDs
├── incident_report.txt  # human-readable summary
├── containment.nft      # generated nftables ruleset
└── ruleset_backup.nft   # only after --apply
```

### Result on the coursework capture

```
PORT SCAN  185.220.101.5 -> 192.168.10.80 : 1499 ports  (replies=0, BLOCKED at perimeter)
SYN FLOOD  3000 SYNs from 254 sources (45.154.255.0/24) -> 192.168.10.80:80
PHISHING   external MTA 103.251.167.22 -> mail host 192.168.10.5
PAYLOAD    103.251.167.55 delivered archive/executable to 10.50.0.105 [CLEARTEXT-HTTP-ON-443]
LATERAL    10.50.0.105 swept 49 internal hosts on TCP/445
C2 BEACON  10.50.0.105 -> 194.26.29.112:443  interval=45.0s +/- 2.4s (CV=0.053)  fake-TLS records=600
MODBUS     10.50.0.105 -> 10.50.0.10  FC01 (Read Coils) x100  [UNAUTHORISED]
```
That's 7 IOCs. The authorised SCADA polling (10.50.0.10 → 10.50.0.40, FC3) is correctly treated as baseline traffic and not flagged.

### Why the C2 beacon stood out

| Interval per beacon | Distribution |
|---|---|
| ![Beacon intervals](figures/beacon_intervals.png) | ![Beacon histogram](figures/beacon_histogram.png) |

*My independent check in Excel of the 599 intervals exported from Wireshark: a tight 45 s cluster with CV 0.053, far below the 0.25 threshold that detector D6 uses.*

### Target architecture

![Target defence-in-depth architecture](figures/target_architecture.png)
*Recommended Purdue-model zones, with conduit controls between each level and a unidirectional gateway protecting control and safety systems.*

---

## Repository contents

```
├── peter_cni_guard.sh                 # the tool
├── LICENSE                            # MIT
├── docs/
│   ├── incident_report.pdf            # full report (47 pages)
│   └── peter_cni_guard.pdf            # script listing with line numbers
└── figures/                           # my own diagrams and beacon analysis
```

The original packet capture and deepfake files are **not included**. They are course materials, and the fake alerts imitate real organisations.

---

## Frameworks and standards

MITRE ATT&CK (Enterprise + ICS) · NIST SP 800-61r3 · NIST CSF 2.0 · NIST SP 800-207 · ISO/IEC 27035-1:2023 · IEC 62443-3-2 · Purdue model · ONR SyAPs · NIS Regulations 2018 · 5-step OPSEC (NSDD 298) · RESIST 2 · DISARM · C2PA

---

## Disclaimer

For **education and authorised defensive use only**. Run `--apply` only on systems you're authorised to change. In real OT environments, test changes in a lab first and get them approved through change control.

## Author

**Peter Nnenyelike**, MSc Cybersecurity, University of Hertfordshire
Portfolio: [peterstech.net](https://peterstech.net) · GitHub: [@PeterOnyeka-Cyber](https://github.com/PeterOnyeka-Cyber)
