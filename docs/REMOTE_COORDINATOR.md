# Optional run summary coordinator

The coordinator receives and returns the bounded version 1 `run-summary` artifact.
It shares a recorded run status, counts and identifying metadata. It leaves source
code, findings and policy enforcement on the runner. Local and CI scanning use the
same run reports and need no coordinator service.

Install with `uv sync --locked --extra coordinator`. Set
`SARASEC_COORDINATOR_CONFIG` to a JSON configuration file and
`SARASEC_COORDINATOR_DATA` to a private directory dedicated to this service.

```json
{
  "projects": [
    {
      "target_id": "demo",
      "repository": "example-org/demo",
      "read_token_env": "DEMO_READ",
      "write_token_env": "DEMO_WRITE"
    }
  ],
  "retention_hours": 168,
  "max_per_project": 1000
}
```

Set the named environment variables to distinct randomly generated lower-case
64-character hex tokens. Generate each with
`python -c "import secrets; print(secrets.token_hex(32))"`. Give publishers only
the write token and consumers only the read token. Restart the service to
rotate a token or change its configuration.

```bash
uv run --extra coordinator uvicorn sarasec.remote.api:app_from_environment \
  --factory --host 127.0.0.1 --port 8765 --no-access-log --no-proxy-headers
```

For remote use, put the loopback listener behind your TLS reverse proxy on the
same host. Configure a request limit of 4 KiB and a finite connection limit at
the proxy. Keep credentials and request bodies out of proxy logs. Protect the
SQLite directory and backups as you would other project metadata.

- `POST /v1/projects/{target_id}/runs` accepts `application/json` with the
  matching write credential in the Bearer header. It returns 201 for a new
  summary, 204 for an identical retry, 409 for a conflicting run ID, or 429
  when the project has filled its quota.
- `GET /v1/projects/{target_id}/runs/{run_id}` requires the matching read
  credential. It returns the summary or 404 when it is missing or expired.
- Each credential is bound to one target, repository and role. The write token
  authenticates the publisher's access to the project. The service stores the
  result the publisher supplies and cannot attest that a scan was performed.
- Expiry starts at receipt. Reads immediately hide expired rows. The service
  removes expired records on startup, periodically while running, and during
  successful writes. Expiry is a database retention policy and does not erase
  copies made in backups or exports.

## Publish and fetch from the CLI

In the terminal workbench, open a stored run and press `S` to preview its
version 1 summary. Enter the operator's HTTPS origin and press Enter to check
its format offline. Use the CLI for authenticated publication.

Use an HTTPS origin supplied by your operator. Preview prints the exact JSON
on standard output and the destination on standard error. Add `--send` to publish.

```bash
uv run sarasec sync push --run-id RUN_ID --url https://coordinator.example
SARASEC_SYNC_TOKEN="$DEMO_WRITE" uv run sarasec sync push \
  --run-id RUN_ID --url https://coordinator.example --send
SARASEC_SYNC_TOKEN="$DEMO_READ" uv run sarasec sync pull \
  --run-id RUN_ID --target demo --repository example-org/demo \
  --url https://coordinator.example
```

For a local walkthrough, use `http://127.0.0.1:8765` with
`--allow-loopback-http` and disposable credentials. Pull writes JSON to
standard output. The client verifies the target, repository and run ID and
leaves the local scan history untouched. Transport uses the system TLS trust
store, sends at most one request and does not follow redirects or environment
proxies. The existing CI context guard refuses transfers from PR or unknown
CI environments. Supply the write credential only in trusted publishing jobs.

The sync client uses one 15-second network deadline for DNS, connection attempts,
TLS, writing the request and reading the response. Platform DNS lookups may
outlive the deadline. The client allows one lookup per process at a time and
returns a timeout without waiting for a stalled lookup to finish.
