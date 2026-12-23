# SOC Automation Home Lab

## Objective

Design, deploy, and automate a hybrid Security Operations Center (SOC) home lab that collects Windows endpoint telemetry, detects credential-dumping activity (Mimikatz, MITRE ATT&CK `T1003`), enriches indicators of compromise (IOCs) through VirusTotal, creates triage-ready alerts in TheHive, and notifies a SOC analyst via email.

Unlike a fully cloud-hosted deployment, this lab runs the **Windows 10 endpoint**, **Wazuh Manager**, and **TheHive** locally on virtual machines while **Shuffler SOAR**, **VirusTotal**, and **email alerting** run in the cloud. An **ngrok** HTTPS tunnel securely bridges the gap so Shuffler Cloud can reach the local TheHive API without exposing raw private IPs.

---

## Skills Learned

- Designing hybrid SOC network & data-flow architecture diagrams (local VMs + cloud SOAR + tunnel boundary).
- Deploying and configuring **Wazuh** (SIEM/XDR) and **TheHive** (Cassandra + Elasticsearch) on local Linux VMs.
- Installing and tuning **Sysmon** on Windows 10.
- Writing custom **Wazuh detection rules** in `local_rules.xml` targeting `OriginalFileName` (evasion-resistant detection mapped to MITRE ATT&CK `T1003`)
- Enabling Wazuh full log archiving (`<logall>`, Filebeat `archives`, `wazuh-archives-*` index pattern)
- Building automated SOAR workflows in **Shuffler** with webhooks, regex hash parsing and email notifications
- Exposing a local lab service safely to a cloud SOAR platform using an **ngrok** HTTPS tunnel
- Troubleshooting real-world integration failures (Elasticsearch JVM memory, Shuffler webhook URL formatting, VirusTotal API v3 endpoint mismatch)

---

## Tools Used

| Tool | Hosting | Purpose |
| :--- | :--- | :--- |
| **VirtualBox** | Local Host | Hypervisor running the Windows 10, Wazuh, and TheHive virtual machines |
| **Windows 10 + Sysmon** | Local VM | Target endpoint generating rich process-creation telemetry (Event ID `1`) |
| **Wazuh (SIEM / XDR)** | Local VM | Collects agent logs, triggers custom detection rule `100002`, and sends alerts to Shuffler via webhook |
| **TheHive** | Local VM (Port `9000`) | Case management system receiving enriched alerts from Shuffler |
| **ngrok** | Local VM / Host → Edge | Creates a public HTTPS domain that forwards Shuffler Cloud requests to local TheHive (`localhost:9000`) |
| **Shuffler** | Cloud (`shuffler.io`) | SOAR platform orchestrating webhook ingestion, hash extraction, enrichment, case creation, and email |
| **VirusTotal API v3** | Cloud | Threat intelligence enrichment returning file hash reputation scores |
| **Email Service** | Cloud | Delivers analyst alert notifications (and optional approval prompts for Active Response) |
| **Mermaid** | Browser | Logical architecture and data-flow diagramming |

---

## Steps

### Step 1 — Architecture & Data Flow Diagram

1. Used Gemini AI to create a workflow diagram specific to the SOC-Automation project.
2. Positioned **ngrok** on the boundary to illustrate how Shuffler Cloud reaches the local TheHive API (port `9000`) while outbound alerts from Wazuh go straight to Shuffler over HTTPS.

<details open>
<summary><b>Slide 1: Workflow Diagram</b></summary>

<img width="1931" height="334" alt="workflow1" src="https://github.com/user-attachments/assets/0c77dd0a-6af7-4f95-9097-2eb3f7529b58" />
</details>


---

### Step 2 — Local VM Provisioning & Tool Installation

1. **Windows 10 Client VM:** Created in VirtualBox and installed **Sysmon** (`Sysmon64.exe -i sysmonconfig.xml`). Verified `Sysmon64` is running in **Services** and logging under **Event Viewer → Microsoft → Windows → Sysmon → Operational**.
2. **Wazuh Server VM:** Installed Wazuh (Indexer, Server, and Dashboard) on a local Ubuntu VM. Saved the generated `admin` and `wazuh` API credentials.
3. **TheHive VM:** Installed prerequisites in order on a local Ubuntu VM: **Java → Cassandra → Elasticsearch → TheHive**.

<details open>
<summary><b>Slide 1: Sysmon Log Monitoring </b></summary>

<img width="1024" alt="sysmon-active-agent" src="https://github.com/user-attachments/assets/64e6edc6-3057-423d-b16a-38818d5d0935" />
</details>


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

<details open>
<summary><b>Slide 1: Active Wazuh-Agent </b></summary>

<img width="1917" height="977" alt="wazuh-active-agent" src="https://github.com/user-attachments/assets/5664595b-ddbc-465b-91e6-ce78ee0c20f9" />
</details>

---

### Step 4 — Sysmon Telemetry Ingestion & Custom Mimikatz Rule

1. Added `Microsoft-Windows-Sysmon/Operational` to the Windows agent's `C:\Program Files (x86)\ossec-agent\ossec.conf` and restarted **Wazuh** service.
2. Enabled full log archiving on the Wazuh Manager (`<logall>yes</logall>` and `<logall_json>yes</logall_json>`), set `archives.enabled: true` in `/etc/filebeat/filebeat.yml`, restarted both services, and created the `wazuh-archives-*` index pattern.
3. Excluded the test `Downloads` folder in Windows Defender (isolated lab VM only), ran Mimikatz, and verified Sysmon Event ID `1` appeared in `archives.json`.
4. Created custom rule `100002` (level `15`, MITRE `T1003`) in `local_rules.xml` matching `OriginalFileName` with PCRE2 `(?i)mimikatz` so renamed binaries still trigger the alert.
5. Tested evasion by renaming `mimikatz.exe` and confirmed rule `100002` triggered in **Security Events**.

<details open>
<summary><b>Slide 1: Custom Rule for detecting mimikatz </b></summary>

<img width="1917" height="826" alt="custom-rule" src="https://github.com/user-attachments/assets/cb683517-daf4-4ddc-bd86-bc13db5cc1e5" />
</details>

<details open>
<summary><b>Slide 1: Detected and generated alert's for mimikatz </b></summary>

<img width="1901" height="971" alt="mimikatz-detection" src="https://github.com/user-attachments/assets/4c75320d-fc88-4a8d-a334-02aa25ee25bf" />
</details>


---

### Step 5 — ngrok Tunnel & Shuffler SOAR Automation

1. **ngrok Tunnel (Local TheHive → Cloud):**
   - Created an ngrok account and static domain.
   - Started the tunnel pointing to TheHive on port `9000`:
     ```bash
     ngrok http 9000 --url https://***-***-***.ngrok-free.dev
     ```
2. **Wazuh → Shuffler Webhook:**
   - Created a workflow in **Shuffler** with a **Webhook** trigger and added the `<integration>` block to Wazuh's `/var/ossec/etc/ossec.conf` filtering `<rule_id>100002</rule_id>`.
3. **SHA-256 Parsing & VirusTotal Enrichment:**
   - Added a **Regex Capture Group** node to strip the `SHA256=` prefix before sending the hash to **VirusTotal API v3**.
   - Verified reputation output under `body.data.attributes.last_analysis_stats.malicious`.
4. **TheHive Alert Creation:**
   - Authenticated the **TheHive** app in Shuffler using the SOAR service account API key and `https://<YOUR_NGROK_DOMAIN>` (no `:9000` port appended).
   - Configured **Create Alert** with timestamp, host, user, PID, command line, MITRE tag `T1003`, source `Wazuh`, and source reference `100002`.
5. **Analyst Email Notification:**
   - Connected the **Email** app in Shuffler to send the alert timestamp, title, and host name to the SOC analyst inbox.

<details open>
<summary><b>Slide 1: Shuffler.io Workflow </b></summary>

<img width="1892" height="966" alt="image" src="https://github.com/user-attachments/assets/e5c96aa4-b253-46f8-ba65-ace3017dc4ae" />

</details>

<details>
<summary><b>Slide 2: TheHive-Alert </b></summary>

<img width="1900" height="922" alt="Screenshot 2026-12-23 171148" src="https://github.com/user-attachments/assets/4c8e97e8-fcec-447d-8240-27d4176d0f7f" />

</details>

<details>
<summary><b>Slide 2: Alert-Details </b></summary>

<img width="1917" height="942" alt="alert-details" src="https://github.com/user-attachments/assets/92803d25-dbd0-4fb6-9af8-9b422d8d6266" />

</details>

<details>
<summary><b>Slide 2: SOC-Email </b></summary>

<img width="720" height="1615" alt="SOC-email" src="https://github.com/user-attachments/assets/a36e4e3e-1926-4dd0-86d2-940545fd3b1a" />

</details>

---

## Troubleshooting Notes

| Issue | Cause | Fix |
| :--- | :--- | :--- |
| TheHive login fails / API unreachable | Elasticsearch crashed from memory pressure | Configured a 2 GB heap limit in `/etc/elasticsearch/jvm.options.d/jvm.options` and restarted Elasticsearch |
| No Mimikatz logs visible in Wazuh Dashboard | Wazuh only indexes rule-matched alerts by default | Enabled `<logall>` / `<logall_json>`, turned on Filebeat `archives`, and added `wazuh-archives-*` index pattern |
| Shuffler webhook received no events | Duplicate `http://https://` scheme in `<hook_url>` | Fixed `<hook_url>` in `ossec.conf` to use a single `https://` scheme and restarted `wazuh-manager` |
| VirusTotal returned HTTP `404` | Shuffler default app queried `/api/v3/files/report` | Forked the VirusTotal app in Shuffler and updated the endpoint to `/api/v3/files/{id}` |
| Shuffler.io → TheHive stopped working after new ngrok domain | Old domain cached in Shuffler auth, or tunnel offline / URL included `:9000` | Verified local `localhost:9000`, ran `ngrok http 9000 --url https://******.ngrok-free.dev`, updated Shuffler auth to `https://<NEW_DOMAIN>` , and re-saved workflow |

---

## References

- **SOC Automation Project (Home Lab) Series (MyDFIR):** [Part 1](https://www.youtube.com/watch?v=XR3eamn8ydQ) · [Part 2](https://www.youtube.com/watch?v=YxpUx0czgx4) · [Part 3](https://www.youtube.com/watch?v=VuSKMPRXN1M) · [Part 4](https://www.youtube.com/watch?v=amTtlN3uvFU) · [Part 5](https://www.youtube.com/watch?v=GNXK00QapjQ)
