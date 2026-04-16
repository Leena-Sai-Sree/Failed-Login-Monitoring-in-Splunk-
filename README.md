# 🔐 SOC Lab: Monitoring Failed Logins in a Windows Environment

![Splunk](https://img.shields.io/badge/Splunk-Enterprise-orange?logo=splunk&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10-blue?logo=windows&logoColor=white)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen)
![Category](https://img.shields.io/badge/Category-Blue%20Team%20%7C%20SOC-darkblue)

---

## 📋 Project Overview

This lab simulates a real-world **SOC analyst workflow** for detecting brute force and credential-stuffing attacks in a Windows environment using **Splunk Enterprise**.

The goal was to design, implement, and validate an end-to-end detection pipeline: from raw Windows Security event logs → regex field extraction → statistical analysis → alerting - mirroring the kind of detection engineering done in production SOC environments.

---

## 🎯 Problem Statement

> **How do you detect repeated failed login attempts on a Windows system and surface them as actionable alerts in a SIEM?**

Failed logins (Windows Event ID 4625) are a primary indicator of:
- Brute force attacks
- Credential stuffing
- Unauthorized access attempts
- Insider threat activity

A single failed login is noise. **A pattern of them is signal.**

---

## 🛠️ Environment & Tools

| Component | Detail |
|---|---|
| **OS** | Windows 10 (log source) |
| **SIEM** | Splunk Enterprise |
| **Log Source** | Windows Security Event Log (via Splunk Universal Forwarder / direct ingestion) |
| **Event of Interest** | Event ID **4625** – An account failed to log on |
| **Techniques** | Field extraction, regex (`rex`), threshold-based alerting |
| **Test Accounts** | Created local accounts to simulate failed login events |

---

## 🔬 Methodology - Step by Step

### Step 1 - Enable Windows Security Auditing

Configured Windows 10 to log failed login attempts through Local Security Policy:

```
secpol.msc → Security Settings → Local Policies → Audit Policy
→ Audit logon events: Failure ✅
```

This ensures **Event ID 4625** is written to the Windows Security log on every failed login.

---

### Step 2 - Simulate Failed Login Events

Created a local test account (`testuser`) and intentionally triggered multiple failed login attempts to generate realistic log data for analysis.

---

### Step 3 - Verify Log Ingestion in Splunk

Confirmed that Event ID 4625 events were being ingested into Splunk with a basic search:

```spl
index=* EventCode=4625 | head 5 | table_raw
```

**Screenshot - Raw Event Log in Splunk:**

![Raw Event Log](screenshots/02-splunk-query-results.png)

Key fields visible in the raw event:
- `EventCode=4625`
- `Keywords=Audit Failure`
- `TaskCategory=User Account Management`
- `Message=An account failed to log on.`
- `Account Name: testuser` (under "Account For Which Logon Failed")

---

### Step 4 - Extract the Failed Username with `rex`

Windows Security logs store the failed account name in unstructured raw text. Used Splunk's `rex` command to extract it with a named capture group:

```spl
index=* EventCode=4625
| rex "Account For Which Logon Failed:\s+Security ID:\s+S-1-0-0\s+Account Name:\s+(?<failed_user>\\S+)"
```

This regex targets the specific section of the log that contains the **account that failed to authenticate** (not the subject/caller), capturing any non-whitespace characters after `Account Name:` into the field `failed_user`.

---

### Step 5 - Build the Detection Query

Full detection query with counting, normalization, thresholding, and sorting:

```spl
index=* EventCode=4625
| rex "Account For Which Logon Failed:\s+Security ID:\s+S-1-0-0\s+Account Name:\s+(?<failed_user>\\S+)"
| eval failed_user=if(failed_user="-", "SYSTEM_OR_UNKNOWN", failed_user)
| stats count by failed_user
| where count > 2
| sort - count
```

**What each line does:**

| Line | Purpose |
|---|---|
| `index=* EventCode=4625` | Filter to only failed login events |
| `rex "..."` | Extract the target account name |
| `eval failed_user=if(...)` | Normalize blank/system entries to a readable label |
| `stats count by failed_user` | Count failures per username |
| `where count > 2` | Threshold: flag accounts with more than 2 failures |
| `sort - count` | Show highest offenders first |

**Screenshot - Detection Query Results:**

![Detection Query](screenshots/03-failed-login-stats.png)

Results show `testuser` with **6 failed attempts** and `SYSTEM_OR_UNKNOWN` with **5** - both above the threshold.

---

### Step 6 - Full Event Table View

Cross-referenced the raw events to validate account mapping:

```spl
index=* EventCode=4625
| table _time, Account_Name, _raw
| sort _time
| head 10
```

**Screenshot - Tabular Event View:**

![Event Table](screenshots/01-event-log-raw.png)

---

### Step 7 - Create a Splunk Alert

Saved the detection query as a **Scheduled Alert** named `Failed Login Detection`:

- **Schedule:** Weekly, every Monday at 6:00 AM
- **Trigger Condition:** Number of Results > 0
- **Action:** Add to Triggered Alerts

**Screenshot - Alert Configuration:**

![Alert Config](screenshots/04-alert-configuration.png)

This simulates the kind of scheduled detection rule a SOC team would deploy to receive proactive notifications on suspicious login patterns.

---

## 📊 Key Splunk Queries (Reference)

```spl
-- Basic verification
index=* EventCode=4625 | head 5

-- Full detection with threshold
index=* EventCode=4625
| rex "Account For Which Logon Failed:\s+Security ID:\s+S-1-0-0\s+Account Name:\s+(?<failed_user>\\S+)"
| eval failed_user=if(failed_user="-", "SYSTEM_OR_UNKNOWN", failed_user)
| stats count by failed_user
| where count > 2
| sort - count

-- Event table view
index=* EventCode=4625
| table _time, Account_Name, _raw
| sort _time
| head 10
```

---

## 📈 Results & Outcomes

| Outcome | Detail |
|---|---|
| ✅ Log ingestion confirmed | EventCode 4625 events successfully indexed in Splunk |
| ✅ Username extraction working | `rex` correctly parsed failed account names from unstructured logs |
| ✅ Threshold detection validated | `testuser` flagged with 6 failures; system accounts separated |
| ✅ Alert configured | Scheduled detection rule created and saved |
| ✅ SOC workflow simulated | End-to-end: data → query → threshold → alert |

---

## 🧠 Skills Demonstrated

- **Windows Security Auditing** - Configuring and interpreting Event ID 4625 logs
- **Splunk SPL** - Writing multi-stage detection pipelines using `rex`, `eval`, `stats`, `where`, `sort`
- **Regex Field Extraction** - Parsing unstructured log text into queryable fields
- **Detection Engineering** - Designing threshold-based rules to surface anomalies
- **Blue Team / SOC Principles** - Applied the detect → analyze → alert workflow used in real SOC environments
- **Brute Force Detection** - Identifying credential attack patterns from log telemetry

---

## 🔁 Possible Extensions

- [ ] Add `earliest=-15m` to scope alerts to a rolling 15-minute window
- [ ] Integrate with a Splunk Dashboard for live visualization
- [ ] Enrich with GeoIP lookup if logs include source IPs
- [ ] Correlate with Event ID 4624 (successful logon) to detect successful brute force completion
- [ ] Add email/webhook action to the alert for real-time SOC notification

---

## 👤 Author

**Leena** - Cybersecurity student building hands-on SOC and blue team skills through home lab projects.

---

*This project was completed as part of a personal cybersecurity home lab. All activity was performed in a controlled, isolated environment.*
