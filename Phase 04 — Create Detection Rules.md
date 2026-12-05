# Phase 4 — Create Detection Rules

In this phase, I created **Microsoft Sentinel Analytics Rules** to detect successful logins before exposing the honeypot to the internet.

The VM is still locked down during this phase so the detections can be tested against a clean baseline.

Any alert that comes up after the VM is exposed does not automatically confirm a compromise. Authentication outcomes, affected accounts, source addresses, and subsequent activity must be reviewed before reaching a conclusion.

---

## 1. Successful VM Login Detection

The first detection monitors successful logins to the honeypot using `DeviceLogonEvents`.
```kusto
let MyDevice = "corp-na02-main";

DeviceLogonEvents
| where DeviceName == MyDevice
| where AccountName in~ ("administrator", "guest")
| where ActionType == "LogonSuccess"
| project TimeGenerated,
          RemoteIP,
          AccountName,
          DeviceName,
          ActionType,
          LogonType
| order by TimeGenerated desc
```

This detection will alert when the `administrator` or `guest` account successfully authenticates to the VM.

![Payload Download](https://imgur.com/rGOvIqj.png)

---

## 2. Successful MySQL Login Detection

The second detection monitors `MySQLAudit_CL` for successful authentication to the MySQL server.

The MySQL general log stores authentication events inside `RawData`, so the query parses the log into useful fields.

```kusto
// SQL Server
let MyDevice = "corp-na02-main";
let FailedConnections =
MySQLAudit_CL
| extend RawData = replace_string(RawData, "\t", " ")
| extend DeviceName = tostring(split(_ResourceId, "/")[-1])
| where DeviceName =~ MyDevice
| where RawData has "Access denied"
| extend ConnectionId = extract(@"^\S+\s+(\d+)\s+Connect", 1, RawData)
| distinct ConnectionId;
MySQLAudit_CL
| extend RawData = replace_string(RawData, "\t", " ")
| extend DeviceName = tostring(split(_ResourceId, "/")[-1])
| where DeviceName == MyDevice
| where RawData has "Connect"
| extend ConnectionId = extract(@"^\S+\s+(\d+)\s+Connect", 1, RawData)
| extend ActionType =
    case(
        RawData has "Access denied", "LogonFailure",
        ConnectionId in (FailedConnections), "Ignore",
        "LogonSuccess"
    )
| where ActionType != "Ignore"
| extend RawData = replace_string(RawData, "\t", " ")
| extend Username = replace_string(tostring(split(tostring(split(RawData,"@")[0]), " ")[-1]), "'", "")
| extend IpAddress = replace_string(tostring(split(split(RawData,"@")[1], " ")[0]), "'", "")
| where ActionType == "LogonSuccess"
| project TimeGenerated, DeviceName, Username, IpAddress, ActionType, RawData
| order by TimeGenerated desc
```

This allows successful MySQL authentication to be separated from failed login attempts.

![Payload Download](https://imgur.com/nx8wTGm.png)

---

## 3. Create Sentinel Analytics Rules

Both queries were then configured as **Microsoft Sentinel Analytics Rules**.

The rules monitor for:

- Successful `administrator` or `guest` VM logins
- Successful MySQL authentication 

The rules were enabled **before Phase 5** so they would already be active when the honeypot became publicly accessible.

![Payload Download](https://imgur.com/ZrqhKKy.png)

![Payload Download](https://imgur.com/n3KBPo7.png)

![Payload Download](https://imgur.com/qoyS2eX.png)
---

## 4. Verify the Clean Baseline

Before exposure, I confirmed the detection rules were active and that there were no unexpected successful logins.

This creates a **clean baseline** before real attacker traffic is introduced.

```text
Clean Environment
       ↓
Logging Enabled
       ↓
Detection Rules Enabled
       ↓
Phase 5 — Expose Honeypot
```

---

## Phase 4 Complete

At the end of Phase 4:

- VM successful-login detection is enabled
- MySQL successful-login detection is enabled
- Sentinel Analytics Rules are active
- The environment has a clean pre-exposure baseline
- The honeypot is ready for **Phase 5 — Weaken & Expose**
