# NordPass activity logs bridge

> **Unofficial, and tested against documented response shapes only.** This bridge has not run against a real NordPass organization or Sophos NG-SIEM HTTP Ingest integration. Its unit tests use a local mock server built from NordPass's Activity Logs API article. Run it with `--dry-run` first and check what it would send.

NordPass Enterprise offers its activity log to other tools only through the Activity Logs API, which is pull only. This script reads the activities by time window and sends each one as one JSON line to a Sophos NG-SIEM HTTP Ingest integration. It puts `"nordpass_record": "activity"` first in each record, and the library parsers in `parsers/nordpass/nordpass-activity-logs` normalize them.

| Data | Endpoint | `nordpass_record` |
| --- | --- | --- |
| Activity log: sign-ins, vault unlocks, item access, sharing and deletion, members, invites, roles, groups, organization settings and integrations | `POST /activities/query` on `https://api-activities.<eu or us>.nordpass.com` | `activity` |

Python 3.9 or later, standard library only. One file: `nordpass_activity_bridge.py`.

## Before you start

**Sophos Fusion.** Go to Security Operations > Integrations > Marketplace, choose Custom, then Set Up under HTTP Ingest. Name it and copy the Integration Key and URL; they are shown once. Add the parsers from `parsers/nordpass/nordpass-activity-logs` under Security Operations > Integrations > Custom Parsers, parent first: test the parent with your own records in Run Test and turn it on, then do the same for each child. A child can't be tested while its parent is off.

**NordPass.** The Activity Logs API needs NordPass Enterprise. An Owner or Admin signs in to the NordPass Admin Panel, selects Integrations, chooses Custom under Events reporting, then Create Token. Name the token, copy the URL and the token, and save them. The URL shows the organization's data center: `api-activities.eu.nordpass.com` is `eu` and `api-activities.us.nordpass.com` is `us`. Tokens last two years; NordPass emails Owners and Admins before one expires, and Reset keeps the name with a new value. The token is for events reporting, which is how NordPass's Splunk, Microsoft Sentinel and CrowdStrike integrations read the same log.

## Configuration

Everything comes from environment variables. Keep the token and the HTTP Ingest key in a secrets manager or an environment file only the bridge's account can read.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NGSIEM_INGEST_URL` | none | The HTTP Ingest URL from Sophos Fusion. Required unless `--dry-run`. |
| `NGSIEM_INGEST_KEY` | none | The HTTP Ingest Integration Key, sent as `Authorization: Bearer`. Required unless `--dry-run`. |
| `NORDPASS_TOKEN` | none | The events reporting token, sent as the whole `Authorization` header as NordPass documents. |
| `NORDPASS_REGION` | `eu` | The organization's data center: `eu` or `us`. |
| `NORDPASS_API_URL` | from the region | Overrides `https://api-activities.<region>.nordpass.com`. |
| `NORDPASS_PER_PAGE` | `100` | Activities per page, 1 to 100. |
| `BRIDGE_STATE_FILE` | `nordpass_activity_state.json` | The cursor and the hashes of recently sent activities. |
| `BRIDGE_LOOKBACK_HOURS` | `24` | How far back the first run starts. |
| `BRIDGE_OVERLAP_SECONDS` | `600` | How much before the cursor each run reads again, for activities that reach NordPass late. Repeats are dropped. |
| `BRIDGE_BATCH_BYTES` | `100000` | Batch size before compression. Sophos recommends about 100 KB per request. |
| `BRIDGE_GZIP` | `1` | Send `Content-Encoding: gzip`. |
| `BRIDGE_HTTP_TIMEOUT` | `60` | Seconds per request. |
| `BRIDGE_DRY_RUN` | `0` | Same as `--dry-run`. |

Only https URLs are accepted, except plain http to this machine for testing.

## Run it

```bash
python3 nordpass_activity_bridge.py --dry-run         # print the NDJSON it would send; sends and saves nothing
python3 nordpass_activity_bridge.py                   # one pass, for cron or a systemd timer
python3 nordpass_activity_bridge.py --interval 300    # keep polling every 5 minutes
```

Exit code 0 means every page was read and sent. On an error the bridge logs it with the HTTP status, stops, and leaves the cursor where it was, so the next run reads the same window again. A response over 64 MB also stops the run, so a broken or hostile endpoint can't use up memory. With `--interval`, any other unexpected error is logged with the line it came from, never a key, and the bridge tries again at the next interval.
With `--interval`, a network error that outlasts the retries is logged, naming only the host, and the bridge tries again at the next interval; a configuration or key error still stops it.
A 408, 429, 500, 502, 503 or 504 that outlasts the retries, a read timeout, and an answer cut off partway count as network errors too; a host name that doesn't resolve stops the bridge if no run has worked yet, since it is most likely a mistyped URL.
An answer that ends short of its Content-Length counts as cut off partway too, so nothing from it is sent or saved. A 501 or 505 stops the bridge, since a retry won't change it, with a message that says what the code means. A user name or password before the host in a URL setting (`user:pass@`) stops the bridge at startup, since it can't use them.

As a systemd service that polls, with the variables in `/etc/nordpass-activity-logs.env` (owned by root, mode 600):

```ini
[Unit]
Description=NordPass activity logs bridge to Sophos NG-SIEM HTTP Ingest
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/nordpass-activity-logs/nordpass_activity_bridge.py --interval 300
EnvironmentFile=/etc/nordpass-activity-logs.env
DynamicUser=yes
StateDirectory=nordpass-activity-logs
WorkingDirectory=/var/lib/nordpass-activity-logs
Restart=on-failure
RestartSec=60

[Install]
WantedBy=multi-user.target
```

`Restart=on-failure` starts the bridge again a minute after it stops, for example when it started before the network was up: a host name that doesn't resolve stops it if no run has worked yet.

## How it reads the API

- Each run posts `{"timestamp_from", "timestamp_to", "per_page", "page"}` to `/activities/query` for the window from the cursor minus the overlap to a few seconds before now (NordPass refuses a `timestamp_to` in the future), and reads every page of that one window. NordPass documents the timestamps only as integers; the bridge uses Unix seconds, the unit the activity records carry in the sample data of Microsoft Sentinel's NordPass solution.
- NordPass refuses a window longer than 90 days, and a query can only page through its 10,000 most recent results. The bridge splits a longer window into 90-day parts, and splits any part that holds more than 10,000 activities in half until each half fits.
- Activities have no ID, so repeats inside the overlap are dropped by a hash of the activity. The bridge sends the new activities oldest first, then moves the cursor past the end of the window. This is the timestamp cursor NordPass asks integrations to keep: it doesn't replay or push missed activities.

NordPass allows 2,000 requests per 5 minutes per IP address. The bridge waits and retries 408, 429, 500, 502, 503 and 504 up to 5 times (6 attempts in all), honoring `Retry-After` up to 5 minutes. HTTP Ingest 400, 401, 403 and 413 are not retried. A redirect from NordPass or HTTP Ingest is refused, not followed, so no token or key goes to another URL, and the run stops with an error that says so.

HTTP Ingest delivers at least once. A crash between sending a batch and saving the cursor can send that batch again; HTTP Ingest does not remove duplicates.
If HTTP Ingest's answer to a batch is cut off partway, the bridge sends that batch again, so it can arrive twice.

The bridge never logs the token, the HTTP Ingest key, or the HTTP Ingest URL path.

## Tests

```bash
python3 -m unittest discover -s bridges/nordpass-activity-logs -p 'test_*.py' -v
```

The tests start a local mock of the Activity Logs API and HTTP Ingest, built from the documented shapes and errors, and check paging, tagging, oldest-first order, the lookback, splitting a window over 90 days and one past the 10,000-result limit, a late activity inside the overlap, repeats, that the cursor moves only after HTTP Ingest accepted the activities, a refused token, a rejected query, dry-run, retries, batching and gzip, the regions, refused redirects, and that no secret reaches the log.

## References

- NordPass Activity Logs API (URLs, header, filters, paging, response, limits, errors): https://support.nordpass.com/hc/en-us/articles/23485641117329-Activity-Logs-API
- Managing NordPass tokens: https://support.nordpass.com/hc/en-us/articles/28596887810065-How-to-manage-NordPass-Tokens
- The Activity Log and its action types: https://support.nordpass.com/hc/en-us/articles/4418022658705-How-to-use-the-Activity-Log
- Sophos Fusion HTTP Ingest setup: https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Integrations/Custom/HTTPIngest/Setup/index.html
- HTTP Ingest API contract, in the Taegis docs for the same platform: https://docs.taegis.secureworks.com/apis/using_http_ingest_api/
