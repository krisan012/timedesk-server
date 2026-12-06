# timedesk-api

The TimeDesk device API. It runs on the TimeDesk server next to hbbs/hbbr and reads their device database read-only.

- 8080 (admin, localhost): device list, queued commands and the update rollout. Timelapse Admin reaches it through the Workers VPC service `timedesk-api`.
- 8081 (check-in, localhost): the Cloudflare tunnel's public hostname points here. TimeDesk PCs check in every 5 minutes.

Needs `python3-nacl`. State lives in `/var/lib/timedesk-api` (systemd `StateDirectory`).

## Deploy

The server runs the file from this folder; don't edit it on the server.

```sh
scp timedesk-api/api.py <user>@<server>:/tmp/api.py
# on the server:
sudo cp /opt/timedesk-api/api.py /opt/timedesk-api/api.py.bak-$(date +%Y%m%d)
python3 -m py_compile /tmp/api.py && sudo install -m 644 /tmp/api.py /opt/timedesk-api/api.py
sudo systemctl restart timedesk-api
curl -s 127.0.0.1:8080/rollout
```

`timedesk-api.service` goes in `/etc/systemd/system/` (then `sudo systemctl daemon-reload`); it only changes when the service setup does.

## Test

`python3 timedesk-api/test_api.py` (needs `python3-nacl`).
