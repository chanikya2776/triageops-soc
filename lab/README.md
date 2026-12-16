# Lab setup

The lab is one Wazuh single-node deployment plus one Linux host running the Wazuh agent
and Atomic Red Team.

## 1. Run Wazuh

Use the official single-node Docker deployment (wazuh-docker repo, `single-node/`), which
needs about 8 GB of RAM for Docker:

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.x.y   # pick the current 4.x release tag
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Dashboard: https://localhost (default credentials are in the Wazuh docs; change them).

**Apple Silicon:** check the current Wazuh docs for ARM64 images. If the indexer or
dashboard won't start, enable Rosetta x86 emulation in Docker Desktop, or run Wazuh and
the lab host on an x86 Ubuntu VM (4 vCPU, 8 GB RAM) and point TriageOps at it.

## 2. Add the lab host

Run an Ubuntu VM or container, install the Wazuh agent for its architecture, and enroll it
with the manager (agent name used below: `lab-ubuntu`). Optional but recommended: install
auditd so command-level techniques raise alerts.

Install Atomic Red Team on the host:

```bash
# PowerShell 7 first (see Microsoft's Linux install docs), then:
pwsh -c "IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics"
```

Only run Atomic tests on a lab machine you own and can rebuild.

## 3. Connect Wazuh to TriageOps

Copy the integration script into the manager container and register it:

```bash
docker cp lab/custom-triageops single-node-wazuh.manager-1:/var/ossec/integrations/
docker exec single-node-wazuh.manager-1 bash -c \
  "chmod 750 /var/ossec/integrations/custom-triageops && chown root:wazuh /var/ossec/integrations/custom-triageops"
```

Add the block from `ossec-integration.xml` inside `<ossec_config>` in
`/var/ossec/etc/ossec.conf`, set `hook_url` to an address the manager can reach, then
restart the manager. Check `/var/ossec/logs/integrations.log` for "HTTP 202".

(The container name can differ; check with `docker ps`.)

## 4. Generate data for the evaluation

```bash
pwsh ./run_atomics.ps1 -Rounds 3     # attacks, logged to run_log.csv
./benign_activity.sh 3               # admin noise, appended to run_log.csv
```

Copy `run_log.csv` back to `lab/` in the repo, then follow the Evaluation section of the
main README.
