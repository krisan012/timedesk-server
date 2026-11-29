# timedesk-api

Small device API that runs on the TimeDesk server droplet next to hbbs/hbbr, as `/opt/timedesk-api/api.py`
(systemd unit `timedesk-api`, needs `python3-nacl`). See timelapse-admin `docs/timedesk.md` for how Timelapse Admin and
TimeDesk PCs reach it.

- **8080 (admin, localhost only):** `GET /devices`, `POST|DELETE /devices/<id>/command`, `GET|PUT /rollout`.
- **8081 (check-in, behind the tunnel's public hostname):** `POST /checkin`, signed with the PC's device key.

## Updates

Each check-in sends `release`, `flavor` (`client` or `host`), `auto_update` and `update` (the PC's last update result).
`PUT /rollout` sets `stable` (the release every PC should run), and optionally `test` with `test_devices` (TimeDesk
IDs that get `test` instead). A PC that can update itself and runs something else gets
`"update": {"release": ..., "manifest_url": "$TIMEDESK_RELEASES_URL/<release>/manifest.json"}`. An empty `stable`
stops offering updates. The PC checks the manifest's signature against the release key built into TimeDesk.

`TIMEDESK_RELEASES_URL` defaults to `https://timedesk-updates.timelapsesoftware.com`, the timedesk-releases R2 bucket.

## Deploy

```
sudo install -m 644 timedesk-api/api.py /opt/timedesk-api/api.py
sudo systemctl restart timedesk-api
```

New tables are created on start; existing data is kept. Older TimeDesk builds don't send version fields and are
answered exactly as before.

## Tests

`python3 -m unittest discover timedesk-api` (needs `pynacl`).
