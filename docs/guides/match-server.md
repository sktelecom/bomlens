---
description: Run one match engine with the full database on a company server, so that every computer can look for copied-in source without installing a database, and point BomLens at it.
---

# How do I run a match server for my team?

[Identifying copied-in source](identify-vendored.md) works with a database on each computer. A server is the better choice when many people scan, when you also want partial matches (the full edition needs about 66 GB of disk), or when the computers have no room for a database. The server holds the database, and each computer sends it file fingerprints, never the source.

No release of the database and the engine image is published yet. Until one is, you need the bundle folder (17 GB) and an image file from whoever provides them. Load the image with `docker load -i <file>`; when its name is not `ghcr.io/sktelecom/bomlens-match-engine:1.0.0`, name it in `BOMLENS_MATCH_ENGINE_IMAGE` for the install and use that name below.

## What does the server need?

- Linux with a Docker engine that runs as root, the usual kind, not rootless Docker or Podman.
- The [command-line archive](../start/first-scan.md) of BomLens. The install also uses the scanner image, which it pulls.
- Disk: about 83 GB free in Docker's storage to install the full edition, 65.5 GB of it in use afterwards. An update needs 83 GB free next to the running version, so plan about 150 GB.
- CPU and memory: with 4 CPUs, looking up 3,180 files including their lines took 4 seconds for one user, 10 seconds for each of 4 at once and 16 seconds for each of 8. The engine itself used less than 200 MB. These figures are with the database files already in the system's file cache. The first lookups after a start take longer, and so does a server with a slow disk or with much less free memory than the database has data; those cases were not measured.

## How do I start it?

Install the full edition without the line index, which the server does not use:

```bash
./scripts/bomlens.sh --install-match-db --match-db-from /media/usb/match-db-2027.01/full --no-match-index
```

Make a folder with the TLS certificate for the server's name (with any intermediate certificates in the same file), its key, and a list of the addresses that may ask.

```text
/srv/match/cert.pem
/srv/match/key.pem
/srv/match/allow.txt      one address or network per line, for example 10.20.0.0/16
```

The engine runs as user 10001, so that user must be able to read the files. This gives it access and keeps other users of the server out:

```bash
sudo chown -R root:10001 /srv/match
sudo chmod 750 /srv/match
sudo chmod 640 /srv/match/*
```

Then start the engine on the installed volume:

```bash
docker run -d --name match-server --restart unless-stopped \
  --read-only --tmpfs /tmp:rw,size=1g --cap-drop ALL --security-opt no-new-privileges \
  -p 443:5443 \
  -v bomlens-match-db-full-2027.01:/var/lib/ldb:ro \
  -v /srv/match:/etc/match:ro \
  -e SCAN_TLS_CERT=/etc/match/cert.pem -e SCAN_TLS_KEY=/etc/match/key.pem \
  -e SCAN_ALLOW_LIST=/etc/match/allow.txt -e SCAN_BLOCK_BY_DEFAULT=true \
  ghcr.io/sktelecom/bomlens-match-engine:1.0.0
```

When the container keeps restarting, `docker logs match-server` says why, for example a key it cannot read. Restart the container after a change to the list.

Leave `SCAN_WORKERS` at 1, its default in this image. With more, a part of a request that fails is left out of the answer without an error.

## Who can use it?

The engine checks no key or login. `SCAN_ALLOW_LIST` alone blocks nobody: `SCAN_BLOCK_BY_DEFAULT=true` is what refuses addresses that are not in the list, with HTTP 403. Docker can show the engine its own gateway address instead of the client's (when its userland proxy carries the connection), so check from a computer outside the list that it is refused, and from one in the list that it is not. When the engine sees only the gateway, leave the list out and restrict the port with the server's firewall, or use a proxy as below.

For logins, keys or a limit on how many requests run at once, put a reverse proxy on the same server in front, and let it do the TLS and the address list as well. In the command above, replace `-p 443:5443` with `-p 127.0.0.1:5443:5443` so that only the proxy reaches the engine, and leave out the `/srv/match` mount and the four `-e` lines. The proxy then has to:

- forward to `http://127.0.0.1:5443`
- give the engine a host name of its own, because the client sends its requests to `/scan/direct` at the root of the host; a path prefix such as `https://tools.example.com/match/` does not work
- allow large request bodies and wait at least 180 seconds for an answer

## How do I check that it runs?

From a computer that is in the list:

```bash
curl https://match.example.com/health
curl https://match.example.com/kb/details
```

The first prints `{"alive": true}`, the second the version of the database (`27.01` for 2027.01). With a company CA, add `--cacert company-ca.pem`.

## What do I set on each computer?

```bash
SCANOSS_API_URL=https://match.example.com ./scripts/bomlens.sh --project MyApp --version 1.0.0 --target ./src --identify-vendored --generate-only
```

`--ui`, `bomlens-ui.bat` and the desktop app read `SCANOSS_API_URL` from their environment too. A desktop app started by clicking sees only variables set for the whole login session ([Company network](company-network.md#how-do-i-trust-my-company-ca) shows how, with another variable). Three more settings can matter:

- `SBOM_EXTRA_CA_CERTS` names your company CA when it signed the server's certificate ([Company network](company-network.md#how-do-i-trust-my-company-ca)). Without it the scan reports that the certificate is not trusted, and identifies nothing.
- `NO_PROXY` has to name the server when the computer uses a proxy that does not reach it.
- `SCANOSS_VERSION_INDEX` names a line index file on that computer, which corrects the version of a match. The engine alone names an early release that holds a file, so the version is usually too low. Unpack `bomlens-snippet-versions.sqlite3.xz` from the index bundle of the same version as the database (`xz -dk`, 8.6 GB) and give its path. It works with `bomlens.sh`, and not with `bomlens-ui.bat` or the desktop app.

To check a computer, open `https://match.example.com/health` from it, then scan: `{Project}_{Version}_vendored.cdx.json` in the result folder has `bomlens:scanoss:status` with the value `matched` or `no-match`. When the server cannot be reached, the scan gives up after about two minutes, the value is `unavailable` and the scan log says why. It never turns to another service.

## How do I update it?

Install the new version next to the running one. The old volume stays because the server uses it, and the command says so. When the command reports too little space, add disk: its advice to run `--remove-match-db` first does not work while the server uses the volume.

```bash
./scripts/bomlens.sh --install-match-db --match-db-from /media/usb/match-db-2027.04/full --no-match-index
docker rm -f match-server
```

Run the `docker run` command from above again with the new volume name (`bomlens-match-db-full-2027.04`), then check `/kb/details`. Scans that run between the two commands find no server. The next `--install-match-db` removes the old volume, or remove it yourself with `docker volume rm`. Tell the people who use a line index to take the new one at the same time: an index of another version names releases the database does not match.
