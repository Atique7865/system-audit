# Linux Command Auditing Runbook (Auditd + Wazuh)

A practical runbook for recording commands executed by a selected human account on an Ubuntu Linux endpoint, forwarding the events to Wazuh, and alerting on a maintained list of high-risk tools.

> **Scope:** This procedure is based on the Wazuh proof of concept for monitoring commands run by a user. It uses Linux Audit (`auditd`) `execve` records and Wazuh analysis. Apply first to a test host, then roll out through change management. Commands and thresholds below are examples; tune them for your environment.

## Goals

- Attribute executed programs to the original login account, including commands run through `sudo` or a root shell.
- Detect execution of selected utilities that may be used for reconnaissance, packet capture, or network access.
- Keep evidence useful for investigation while managing audit volume and protecting sensitive data.

This records process execution metadata. It does **not** capture complete terminal input, shell built-ins, command output, or every action performed by a process. For broader Linux system-call monitoring, use additional audit rules and endpoint telemetry.

## Architecture

1. Linux Audit records process execution on the endpoint.
2. Wazuh agent reads `/var/log/audit/audit.log` and ships events.
3. Wazuh manager decodes audit events, checks a CDB list, and raises alerts.
4. Analysts investigate the alert against change tickets, user activity, host role, and surrounding events.

## Prerequisites and decisions

- Ubuntu endpoint with `auditd` and a connected Wazuh agent.
- Wazuh manager with administrative access.
- Identify the target account's **login UID** (`auid`), not a guessed UID. `auid` remains associated with the original login through `sudo`/`su` in common configurations.
- Confirm the local `auditd` rules are compatible with existing rules. Audit rules may be immutable until reboot (`-e 2`); do not try to override an immutable policy.
- Decide who owns the suspicious-program list, how alerts are handled, log retention, and the maintenance window.

Run privileged commands only with approved administrative access. On shared or regulated systems, notify affected users and confirm the organization’s monitoring and retention requirements first.

## 1. Identify and record the account

On the endpoint:

```bash
getent passwd analyst
id analyst
```

Replace `analyst` with the account to monitor. Record the numeric UID, host, owner, reason, approving change/ticket, and deployment time. Do not copy the example UID `1000` without checking the host.

For multiple accounts, create and validate separate rules for each UID, or adopt a centrally managed rule strategy. Avoid broad all-user auditing until event volume and privacy impact are understood.

## 2. Install and start Auditd

```bash
sudo apt-get update
sudo apt-get install auditd audispd-plugins
sudo systemctl enable --now auditd
sudo systemctl status auditd --no-pager
```

Confirm audit logging is active and that `/var/log/audit/audit.log` is being written:

```bash
sudo auditctl -s
sudo ls -l /var/log/audit/audit.log
```

## 3. Add execution rules

The Wazuh example uses `execve` rules for both 32-bit and 64-bit architectures, keyed as `audit-wazuh-c`. `auid=1000` is a placeholder; replace it with the approved numeric login UID. The `egid!=994` exclusion is environment-specific (often intended to omit a service group); verify the group ID before using it. Remove that filter if it is not valid for your host.

Create the persistent rules file as root. You can use either Vim or Nano. Replace
`1001` below with the numeric UID recorded in section 1 before saving.

**Using Vim:**

```bash
sudo vim /etc/audit/rules.d/50-wazuh-command-audit.rules
```

Press `i` to enter Insert mode, type or paste the two rules below, then press
`Esc`, type `:wq`, and press `Enter` to save and exit.

**Using Nano:**

```bash
sudo nano /etc/audit/rules.d/50-wazuh-command-audit.rules
```

Type or paste the two rules below. Press `Ctrl+O`, then `Enter` to write the
file, and press `Ctrl+X` to exit.

Use this exact file content, with the UID updated for your target account:

```text
-a always,exit -F arch=b32 -S execve -F auid=1001 -F auid!=-1 -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F auid=1001 -F auid!=-1 -k audit-wazuh-c
```

If your deployment requires the Wazuh example’s group exclusion, append
`-F egid!=994` to each applicable rule only after confirming `994` is the
intended group ID. On platforms that do not support `b32`, omit that rule if
loading reports it as unsupported.

Confirm the file was saved with the intended UID and rules before loading it:

```bash
sudo cat /etc/audit/rules.d/50-wazuh-command-audit.rules
```

Load and inspect the rules:

```bash
sudo augenrules --load
sudo auditctl -l
sudo auditctl -s
```

Look for both `execve` rules and the key `audit-wazuh-c`. Check the `lost` counter from `auditctl -s`; a growing nonzero value can mean events are being dropped and needs investigation. Persistent rules are typically stored under `/etc/audit/rules.d/`; the Wazuh guide instead appends to `/etc/audit/audit.rules`. Use the mechanism managed by your distribution/configuration, not both blindly.

## 4. Configure the Wazuh agent

Edit the agent configuration as root:

```bash
sudo vim /var/ossec/etc/ossec.conf
```

This is an existing configuration file. Do not replace its contents. In Vim,
type `/</ossec_config>` and press `Enter` to find the opening tag. Move to a
blank line before the matching `</ossec_config>`, press `i` to enter Insert
mode, and add this block:

```xml
<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>
```

Press `Esc`, type `:wq`, and press `Enter` to save and exit. If a matching
`<localfile>` entry for this audit log already exists, keep one copy rather
than adding a duplicate. In Vim, `:q!` exits without saving if you need to
discard an accidental edit.

Restart the agent and check status/logs:

```bash
sudo systemctl restart wazuh-agent
sudo systemctl status wazuh-agent --no-pager
sudo tail -n 50 /var/ossec/logs/ossec.log
```

Use your configuration management or Wazuh centralized agent configuration where applicable. Avoid duplicate `<localfile>` entries for the same log.

## 5. Configure suspicious-command detection on the Wazuh manager

The manager's CDB list maps executable command names to a severity label.
Create or edit the list with Vim:

```bash
sudo vim /var/ossec/etc/lists/suspicious-programs
```

This file may be new. Press `i`, enter the entries below (or add them to the
existing list without removing entries you still need), then press `Esc`,
type `:wq`, and press `Enter`.

```text
nc:red
ncat:yellow
tcpdump:orange
```

Treat this as a starter list only. Names can be benign in approved troubleshooting; labels are triage hints, not proof of malicious activity. Maintain the list through review and change control. Avoid putting secrets or command arguments in this file.

Register the list in the manager's existing `/var/ossec/etc/ossec.conf`:

```bash
sudo vim /var/ossec/etc/ossec.conf
```

In Vim, search for `<ruleset>` by typing `/<ruleset>` and pressing `Enter`.
Add the `<list>` line below inside the existing `<ruleset>` element; do not
create a second `<ruleset>` block or overwrite the file. If this list is
already registered, do not add it again.

```xml
<list>etc/lists/suspicious-programs</list>
```

Save and exit with `Esc`, `:wq`, `Enter`. The `audit-keys` list maps audit
keys to event types and should include the command key used above. Edit the
manager's existing list (commonly `/var/ossec/etc/lists/audit-keys`) with Vim:

```bash
sudo vim /var/ossec/etc/lists/audit-keys
```

Add the mapping on its own line, preserving other mappings. If the file or
parent directory is absent, check the installed Wazuh layout before creating
it. Save with `Esc`, `:wq`, `Enter`.

```text
audit-wazuh-c:command
```

Edit the existing local rule file in Vim:

```bash
sudo vim /var/ossec/etc/rules/local_rules.xml
```

Do not replace the file. Check that rule ID `100210` is not already in use and
confirm the parent rule ID against the installed Wazuh ruleset/version before
deployment. Find the existing rules/groups in the file, then add this rule
group at the appropriate location (for example, alongside other top-level
`<group>` blocks). In Vim, search for the ID by typing `/100210` and pressing
`Enter`; press `n` to check later matches. Do not nest a new top-level group
inside another group.
The following follows the Wazuh proof-of-concept format:

```xml
<group name="audit,">
  <rule id="100210" level="12">
    <if_sid>80792</if_sid>
    <list field="audit.command" lookup="match_key_value">etc/lists/suspicious-programs</list>
    <description>Audit: suspicious command executed: $(audit.exe)</description>
    <group>audit_command,</group>
  </rule>
</group>
```

Save with `Esc`, `:wq`, `Enter`. If your editor reports a write-permission
error, exit without saving and reopen the file with the `sudo vim` command
above. After editing XML, check manager logs/configuration validation for
syntax errors before relying on alerts.

The PoC list has labels such as `red` and compares a value using `check_value`. If you want severity-specific rules, create separate rules with `check_value="red"` / `yellow` / `orange`, and confirm the exact syntax supported by your Wazuh version. Do not deploy a rule that has not been validated against a representative event.

Compile the CDB list and validate/restart using the procedures for your installed Wazuh version. Common package installs provide `/var/ossec/bin/wazuh-logtest`; use it with a captured, sanitized audit event and confirm the intended rule matches. Then restart the manager during an approved window:

```bash
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager
```

If the list is not compiled or a manager validation error occurs, the alert may not fire. Review manager logs after restart.

## 6. Validate end to end

Use a maintenance-approved, harmless command under the monitored account, such as:

```bash
id
```

Check that the endpoint logged the execution:

```bash
sudo ausearch -k audit-wazuh-c -ts recent -i
```

Then verify the event appears in Wazuh Threat Hunting. Use the dashboard query from the guide as a starting point:

```text
data.audit.command:id
```

To test the suspicious-command alert, use a lab endpoint and an approved test binary/list entry. Do not run network listeners, packet captures, destructive commands, or malware-like commands on production just to generate an alert. Record the test timestamp, host, event ID, expected rule, and observed result.

## 7. Daily and weekly operations

### Daily alert review

For each high-severity alert, capture:

- Alert timestamp and time zone; endpoint and agent ID.
- Account name and login UID (`auid`), effective user (`uid`/`euid`) when present.
- Executable and command fields available in the event.
- Parent process, session, source/login context, and related authentication events where available.
- Whether execution matches a ticket, maintenance activity, or approved tool use.
- Analyst disposition, evidence references, and escalation/containment actions.

Correlate with authentication logs, sudo records, EDR/process telemetry, change records, and network events. Preserve original event data. Do not assume an executable name alone establishes intent.

### Weekly control checks

- Confirm Auditd and Wazuh agent are healthy on in-scope endpoints.
- Review `auditctl -s` for dropped events and disk backlog warnings.
- Confirm events are arriving in the manager and test alerting with an approved benign test.
- Review suspicious-program list additions/removals and false positives.
- Check disk usage, log rotation, retention, access controls, and time synchronization.
- Verify the monitored account list still matches current access and ownership.

### Incident response

If activity is not authorized, preserve the alert and related logs, identify the session and scope, notify the incident response owner, and follow the organization’s containment process. Consider disabling credentials or isolating the endpoint only under the incident response authority. Record actions and timestamps. Do not delete audit evidence during investigation.

## 8. Troubleshooting

| Symptom | Checks |
|---|---|
| No audit event | Confirm UID/`auid`, loaded rules (`auditctl -l`), Auditd status, architecture support, and `auditctl -s` lost/backlog values. Test a new process execution; already-running processes are not retroactively recorded. |
| Audit log has events but Wazuh does not | Confirm the `<localfile>` block, agent status, file permissions, agent logs, and manager connectivity. |
| Event arrives but no alert | Confirm the event decodes with `audit.command`, the CDB text and compiled list are current, the list is configured, parent SID/rule syntax is valid, and rule ID is unique. Test with `wazuh-logtest`. |
| Excessive event volume | Narrow scope to approved UIDs, review exclusions carefully, check audit backlog and disk capacity, and tune centrally. Do not silently drop security-relevant events. |
| Rule load fails | Inspect manager logs and XML, verify installed Wazuh syntax/version, and revert the last rule/list change. |

## 9. Rollback

1. Record the time and approving ticket. Remove the dedicated rule file or the specific rules added to it.
2. Reload Auditd rules with `sudo augenrules --load`; confirm with `sudo auditctl -l`. If rules are immutable, use the approved reboot/change procedure.
3. Remove only the dedicated Wazuh `<localfile>` block if no longer needed, then restart the agent.
4. Revert the custom list/rule and list registration on the manager, validate configuration, then restart the manager.
5. Confirm normal agent/manager health and preserve logs according to retention policy.

## Deployment record

| Field | Value |
|---|---|
| Change/ticket |  |
| Host / environment |  |
| OS and version |  |
| Wazuh agent / manager versions |  |
| Account / UID (`auid`) |  |
| Audit rule key | `audit-wazuh-c` |
| Rule IDs deployed |  |
| Deployment / validation time (UTC) |  |
| Operator / reviewer |  |
| Validation result / evidence |  |
| Rollback owner |  |

## Reference

- [Wazuh: Monitoring execution of malicious commands](https://documentation.wazuh.com/current/proof-of-concept-guide/audit-commands-run-by-user.html)
- [Wazuh: Monitoring system calls](https://documentation.wazuh.com/current/user-manual/capabilities/system-calls-monitoring/index.html)

---

This README is an operational starting point, not a compliance certification. Validate the syntax, parent rule IDs, list compilation, retention settings, and policy requirements against the versions and controls deployed in your environment.
