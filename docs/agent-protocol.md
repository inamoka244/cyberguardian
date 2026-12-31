# Agent protocol

The Windows agent (`cyberguardian-agent`) is a small outbound-only process. It never listens on a
port, connects only to its configured server, and does exactly two things: run the read-only
collector when asked, and execute one of five allow-listed actions after the server proves that a
human approved it.

Protocol version: **1** (`AGENT_PROTOCOL_VERSION`). Both ends reject a mismatch.

## Pairing

1. The operator creates a challenge in the web UI (`POST /api/v1/pairings`). The server stores the
   SHA-256 of a random code with an expiry (default 10 minutes) and returns the code once together
   with a ready-to-run command.
2. On the device: `cyberguardian-agent pair --server <url> --pairing-id <id> --pairing-code <code>`.
   The agent refuses plain `http://` unless the host is loopback.
3. `POST /api/v1/agent/pair` with the pairing id, code, device information and agent version. The
   server verifies the hash, checks expiry, marks the challenge **consumed** (single use), creates
   a `Device` record and returns `device_id`, `agent_token` and `hmac_secret`.
4. The agent stores the credentials under `%LOCALAPPDATA%\CyberGuardian\agent.json`, protected with
   DPAPI for the current user.

## Signed requests

Every agent request after pairing carries:

| Header | Content |
|---|---|
| `X-CG-Device` | device id |
| `X-CG-Timestamp` | Unix seconds |
| `X-CG-Nonce` | random 128-bit hex value, never reused |
| `X-CG-Signature` | hex HMAC-SHA256 over `device_id\ntimestamp\nnonce\nmethod\npath\nsha256(body)` keyed with `hmac_secret` |

The agent also presents its per-device token as an `Authorization: Bearer` credential; both the
token and a valid signature are required. The server rejects timestamps outside ±120 seconds and
stores nonces; a reused nonce is answered with `409`.

## Task delivery

| Endpoint | Agent | Purpose |
|---|---|---|
| `POST /api/v1/agent/heartbeat` | every poll | Reports version, admin status and remediation flag; refreshes `last_seen`. |
| `GET /api/v1/agent/tasks` | every poll (default 15 s) | Returns pending `AgentTask`s for this device that have not expired (default TTL 1 hour). |
| `POST /api/v1/agent/tasks/{id}/result` | after work | Submits the outcome. Task ids and job ids are taken from the server's task record, never from agent data. |

Task kinds: `scan` (run the collector), `remediate` and `rollback`.

### Scan

The agent runs `collect.ps1` with PowerShell and returns the sentinel-delimited JSON document. The
**server** evaluates the payload (`evaluate()`), applies the rules engine and stores results. The
agent therefore cannot influence scoring — it only reports raw settings. Section-level errors in
the payload become `ERROR` results for the affected checks.

### Remediate / rollback

1. The server has already recorded an approval (see [security-model.md](security-model.md)) and
   created a `RemediationJob`. It queues a task with `action_id`, `job_id` and the approval id —
   never a script.
2. The agent checks `action_id` against its own `ACTIONS` allow-list, verifies it is running with
   `--allow-remediation`, and checks required permissions (administrator) on the device.
3. It runs the action's **snapshot** script, compares with the desired state, runs **apply** only
   if needed, then runs **verify**.
4. It posts the outcome: `applied`, `precondition_failed`, `rejected_by_policy`, `failed` or
   `unsupported`, with the before/after snapshots, verification status and output.
5. A **rollback** task restores the snapshot recorded before the job, using the action's fixed
   rollback script, and is verified the same way.

## Failure handling

- Agent offline: tasks wait until their TTL; the job ends as `expired`.
- Agent reports `failed` or verification does not confirm the change: the job is `failed` or
  `verification_failed`; rollback remains available for both when a snapshot exists.
- Unknown task kind or non-allow-listed action: the agent replies `unsupported`/`failed` and
  changes nothing.

## Local-only mode

`cyberguardian-agent scan-local` runs the collector and prints the score and failing checks without
a server. `cyberguardian-agent doctor` prints a health report (OS, collector result per section,
admin status, pairing state).
