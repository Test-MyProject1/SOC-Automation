# SOC Automation Home Lab

## Objective

Design, deploy, and automate a hybrid Security Operations Center (SOC) home lab that collects Windows endpoint telemetry, detects credential-dumping activity (Mimikatz, MITRE ATT&CK `T1003`), enriches indicators of compromise (IOCs) through VirusTotal, creates triage-ready alerts in TheHive 5, and notifies a SOC analyst via email.

Unlike a fully cloud-hosted deployment, this lab runs the **Windows 10 endpoint**, **Wazuh Manager**, and **TheHive 5** locally on virtual machines while **Shuffle SOAR**, **VirusTotal**, and **email alerting** run in the cloud. An **ngrok** HTTPS tunnel securely bridges the gap so Shuffle Cloud can reach the local TheHive API without exposing raw private IPs.

---

## Skills Learned

- Designing hybrid SOC network & data-flow architecture diagrams (local VMs + cloud SOAR + tunnel boundary)
- Deploying and configuring **Wazuh** (SIEM/XDR) and **TheHive 5** (Cassandra + Elasticsearch) on local Linux VMs
- Installing and tuning **Sysmon** on Windows 10 for process-creation telemetry (Event ID `1`)
- Writing custom **Wazuh detection rules** in `local_rules.xml` targeting `OriginalFileName` (evasion-resistant detection mapped to MITRE ATT&CK `T1003`)
- Enabling Wazuh full log archiving (`<logall>`, Filebeat `archives`, `wazuh-archives-*` index pattern)
- Building automated SOAR workflows in **Shuffle** with webhooks, regex hash parsing, REST API integration, and email notifications
- Exposing a local lab service safely to a cloud SOAR platform using an **ngrok** HTTPS tunnel
- Troubleshooting real-world integration failures (Elasticsearch JVM memory, Shuffle webhook URL formatting, VirusTotal API v3 endpoint mismatch)

---

## Tools Used

| Tool | Hosting | Purpose |
| :--- | :--- | :--- |
| **VirtualBox** | Local Host | Hypervisor running the Windows 10, Wazuh, and TheHive virtual machines |
| **Windows 10 + Sysmon** | Local VM | Target endpoint generating rich process-creation telemetry (Event ID `1`) |
| **Wazuh (SIEM / XDR)** | Local VM | Collects agent logs, triggers custom detection rule `100002`, and sends alerts to Shuffle via webhook |
| **TheHive 5** | Local VM (Port `9000`) | Case management system receiving enriched alerts from Shuffle |
| **ngrok** | Local VM / Host → Edge | Creates a public HTTPS domain that forwards Shuffle Cloud requests to local TheHive (`localhost:9000`) |
| **Shuffle** | Cloud (`shuffle.io`) | SOAR platform orchestrating webhook ingestion, hash extraction, enrichment, case creation, and email |
| **VirusTotal API v3** | Cloud | Threat intelligence enrichment returning file hash reputation scores |
| **Email Service** | Cloud | Delivers analyst alert notifications (and optional approval prompts for Active Response) |
| **draw.io** | Browser | Logical architecture and data-flow diagramming |

---

## Architecture Diagram

```mermaid
flowchart LR
    subgraph LOCAL["Local Host / Virtual Network (Private IPs)"]
        WIN["Windows 10 VM (Sysmon + Wazuh Agent)"]
        WAZ["Wazuh Manager VM (SIEM / XDR)"]
        HIVE["TheHive 5 VM (Port 9000)"]
        NGROK["ngrok Tunnel (Public HTTPS -> Port 9000)"]
    end

    subgraph CLOUD["Cloud / Internet"]
        SHU["Shuffle SOAR (Cloud)"]
        VT["VirusTotal API v3"]
        MAIL["Email Service"]
        ANALYST["SOC Analyst"]
    end

    WIN -->|"1. Send Telemetry (LAN)"| WAZ
    WAZ -->|"2. Alert Webhook (Outbound HTTPS)"| SHU
    SHU -->|"3. Query SHA-256"| VT
    VT -->|"4. Reputation Score"| SHU
    SHU -->|"5. Create Alert (HTTPS to ngrok)"| NGROK
    NGROK -->|"6. Forward to localhost:9000"| HIVE
    SHU -->|"7. Alert Email"| MAIL
    MAIL -->|"8. Notify Analyst"| ANALYST
```

> **Figure 1:** Hybrid SOC Automation architecture diagram showing local VMs, outbound webhook flow, and the ngrok tunnel enabling Shuffle Cloud to create alerts in local TheHive 5.

*Replace with your exported draw.io image:* `<!-- ![Figure 1: Hybrid SOC Architecture Diagram](screenshots/01-architecture-diagram.png) -->`

---

## Steps

### Step 1 — Architecture & Data Flow Diagram

1. Mapped out the logical architecture in **draw.io**, separating **Local Virtual Network** and **Cloud / Internet** boundaries.
2. Positioned **ngrok** on the boundary to illustrate how Shuffle Cloud reaches the local TheHive API (port `9000`) while outbound alerts from Wazuh go straight to Shuffle over HTTPS.
3. Color-coded each step: telemetry (gray), outbound alert webhook (blue), IOC enrichment (green), inbound tunnel to TheHive (purple), and analyst notification (orange).

*Add your screenshot here with a caption:*
> **Figure 1:** Logical diagram built in draw.io.

---

### Step 2 — Local VM Provisioning & Tool Installation

1. **Windows 10 Client VM:** Created in VirtualBox and installed **Sysmon** (`Sysmon64.exe -i sysmonconfig.xml`). Verified `Sysmon64` is running in **Services** and logging under **Event Viewer → Microsoft → Windows → Sysmon → Operational**.
2. **Wazuh Server VM:** Installed Wazuh (Indexer, Server, and Dashboard) on a local Ubuntu VM. Saved the generated `admin` and `wazuh` API credentials.
3. **TheHive 5 VM:** Installed prerequisites in order on a local Ubuntu VM: **Java → Cassandra → Elasticsearch → TheHive 5**.

> **Figure 2:** *[Describe your screenshot — e.g., Local VMs running in VirtualBox and Sysmon Operational logs in Event Viewer.]*

---

### Step 3 — Server Configuration & Windows Agent Onboarding

1. **TheHive Stack:**
   - Updated `/etc/cassandra/cassandra.yaml` (`cluster_name`, `listen_address`, `rpc_address`, `seed_provider`), cleared `/var/lib/cassandra/*`, and started Cassandra.
   - Updated `/etc/elasticsearch/elasticsearch.yml` (`cluster.name`, `node.name`, `network.host`, `http.port: 9200`, `cluster.initial_master_nodes`), started and enabled Elasticsearch.
   - Granted ownership of `/opt/thp` to `thehive:thehive`, updated `/etc/thehive/application.conf`, started TheHive, and confirmed access at `http://<THEHIVE_LOCAL_IP>:9000`.
   - Created a new organization, an **Analyst** user, and a **SOAR** service account with an API key.
2. **Wazuh Agent:**
   - Deployed the Windows Wazuh Agent via the dashboard-generated PowerShell command and started `WazuhSvc`.
   - Confirmed the Windows 10 agent appears as **Active** in the Wazuh Dashboard.

> **Figure 3:** *[Describe your screenshot — e.g., Active Windows 10 agent connected in the Wazuh Dashboard.]*

---

### Step 4 — Sysmon Telemetry Ingestion & Custom Mimikatz Rule

1. Added `Microsoft-Windows-Sysmon/Operational` to the Windows agent's `C:\Program Files (x86)\ossec-agent\ossec.conf` and restarted **Wazuh** service.
2. Enabled full log archiving on the Wazuh Manager (`<logall>yes</logall>` and `<logall_json>yes</logall_json>`), set `archives.enabled: true` in `/etc/filebeat/filebeat.yml`, restarted both services, and created the `wazuh-archives-*` index pattern.
3. Excluded the test `Downloads` folder in Windows Defender (isolated lab VM only), ran Mimikatz, and verified Sysmon Event ID `1` appeared in `archives.json`.
4. Created custom rule `100002` (level `15`, MITRE `T1003`) in `local_rules.xml` matching `OriginalFileName` with PCRE2 `(?i)mimikatz` so renamed binaries still trigger the alert.
5. Tested evasion by renaming `mimikatz.exe` and confirmed rule `100002` triggered in **Security Events**.

> **Figure 4:** *[Describe your screenshot — e.g., Custom alert ID 100002 firing in Wazuh even after renaming the executable.]*

---

### Step 5 — ngrok Tunnel & Shuffle SOAR Automation

1. **ngrok Tunnel (Local TheHive → Cloud):**
   - Created an ngrok account and static domain (`https://<YOUR_NGROK_DOMAIN>`).
   - Started the tunnel pointing to TheHive on port `9000`:
     ```bash
     ngrok http --url=<YOUR_NGROK_DOMAIN> 9000
     ```
2. **Wazuh → Shuffle Webhook:**
   - Created a workflow in **Shuffle** with a **Webhook** trigger and added the `<integration>` block to Wazuh's `/var/ossec/etc/ossec.conf` filtering `<rule_id>100002</rule_id>`.
3. **SHA-256 Parsing & VirusTotal Enrichment:**
   - Added a **Regex Capture Group** node to strip the `SHA256=` prefix before sending the hash to **VirusTotal API v3**.
   - Verified reputation output under `body.data.attributes.last_analysis_stats.malicious`.
4. **TheHive 5 Alert Creation:**
   - Authenticated the **TheHive 5** app in Shuffle using the SOAR service account API key and `https://<YOUR_NGROK_DOMAIN>` (no `:9000` port appended).
   - Configured **Create Alert** with timestamp, host, user, PID, command line, MITRE tag `T1003`, source `Wazuh`, and source reference `100002`.
5. **Analyst Email Notification:**
   - Connected the **Email** app in Shuffle to send the alert timestamp, title, and host name to the SOC analyst inbox.

> **Figure 5:** *[Describe your screenshot — e.g., Completed Shuffle SOAR workflow showing green execution status across all nodes.]*

> **Figure 6:** *[Describe your screenshot — e.g., Automated alert created inside TheHive 5 with enriched host/process metadata.]*

> **Figure 7:** *[Describe your screenshot — e.g., Email notification received by the SOC analyst.]*

---

## Troubleshooting Notes

| Issue | Cause | Fix |
| :--- | :--- | :--- |
| TheHive login fails / API unreachable | Elasticsearch crashed from memory pressure | Configured a 2 GB heap limit in `/etc/elasticsearch/jvm.options.d/jvm.options` and restarted Elasticsearch |
| No Mimikatz logs visible in Wazuh Dashboard | Wazuh only indexes rule-matched alerts by default | Enabled `<logall>` / `<logall_json>`, turned on Filebeat `archives`, and added `wazuh-archives-*` index pattern |
| Shuffle webhook received no events | Duplicate `http://https://` scheme in `<hook_url>` | Fixed `<hook_url>` in `ossec.conf` to use a single `https://` scheme and restarted `wazuh-manager` |
| VirusTotal returned HTTP `404` | Shuffle default app queried `/api/v3/files/report` | Forked the VirusTotal app in Shuffle and updated the endpoint to `/api/v3/files/{id}` |
| Shuffle → TheHive stopped working after new ngrok domain | Old domain cached in Shuffle auth, or tunnel offline / URL included `:9000` | Verified local `localhost:9000`, ran `ngrok http --url=<NEW_DOMAIN> 9000`, updated Shuffle auth to `https://<NEW_DOMAIN>` (no port), and re-saved workflow |

---

## References

- **SOC Automation Project (Home Lab) Series (MyDFIR):** [Part 1](https://www.youtube.com/watch?v=XR3eamn8ydQ) · [Part 2](https://www.youtube.com/watch?v=YxpUx0czgx4) · [Part 3](https://www.youtube.com/watch?v=VuSKMPRXN1M) · [Part 4](https://www.youtube.com/watch?v=amTtlN3uvFU) · [Part 5](https://www.youtube.com/watch?v=GNXK00QapjQ)
- **GitHub Portfolio Guide (MyDFIR):** [Create a Cybersecurity Portfolio on Github](https://www.youtube.com/watch?v=p59B-I67yf8)
