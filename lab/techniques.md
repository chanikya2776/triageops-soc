# Lab techniques (Linux)

Run each with `Invoke-AtomicTest <ID> -TestNumbers 1`. Keep the ones that raise a Wazuh
alert; list the silent ones under "Detection gaps" in the README.

| ATT&CK ID | Technique | Alerts in Wazuh? | Notes |
| --- | --- | --- | --- |
| T1136.001 | Create local account | | |
| T1053.003 | Cron persistence | | |
| T1098.004 | SSH authorized keys | | |
| T1543.002 | Systemd service | | |
| T1548.003 | Sudo and sudoers abuse | | |
| T1087.001 | Local account discovery | | may need auditd |
| T1105 | Ingress tool transfer | | may need auditd |
| T1070.003 | Clear command history | | may need auditd |
| T1110.001 | Password guessing (failed SSH logins) | | |
