# Windows Brute Force Detections (Splunk SPL)

Detection rules written and tested in Splunk Enterprise against the
public Splunk attack_data dataset for MITRE ATT&CK T1110.003
(generic_password_spray).

## Rules

### 1. Repeated failed logons (brute_force_failures.spl)
Flags any account with 5 or more failed logons (Event ID 4625) and
shows how many distinct source workstations were involved.
Result on test data: Administrator, 14 failures, 11 sources.

### 2. Failures followed by success (failures_then_success.spl)
Flags accounts with 5 or more failed logons and at least one successful
logon (4624). A success after repeated failures suggests the guess
worked, so this is the higher-priority alert.
Result on test data: Administrator, 14 failures, 1 success.

## Data source
Windows Security event log (XML): 4625 failed logon, 4624 successful logon.
Fields were extracted at search time with rex.

## Known limitations and tuning
- The test data is a single-account brute force, not a multi-account
  spray. A spray rule (one source, many usernames) would need different
  data to validate.
- The IpAddress field is empty in this dataset, so the workstation
  name was used as the source indicator.
- No time window is applied because event timestamps were set at
  upload. In production I would bucket by time (for example 10 minutes)
  and tune thresholds per environment.
- Likely false positives: users mistyping passwords, service accounts
  with expired credentials, and password-expiry lockouts. Mitigations:
  allowlist known service accounts and raise thresholds for
  business-critical accounts.

## Author
Gary Gracia