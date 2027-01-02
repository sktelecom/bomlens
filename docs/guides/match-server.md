---
description: Run one match engine with the full database on a company server, so that every computer can look for copied-in source without installing a database, and point BomLens at it.
---

# How do I run a match server for my team?

[Identifying copied-in source](identify-vendored.md) works with a database on each computer. A server is the better choice when many people scan, when you also want partial matches (the full edition needs about 66 GB of disk), or when the computers have no room for a database. The server holds the database, and each computer sends it file fingerprints, never the source.

No release of the database and the engine image is published yet. Until one is, you need the bundle folders and the image from whoever gave them to you.

## What does the server need?

- Linux with a rootful Docker engine.
- Disk: about 83 GB free in Docker's storage to install the full edition, 65.5 GB of it in use afterwards. An update needs the same room again while both versions are there.
- CPU and memory: with 4 CPUs, looking up 3,180 files including their lines took 4 seconds for one user, 10 seconds for each of 4 at once and 16 seconds for each of 8. The engine itself used less than 200 MB. Memory that is left over helps, because the system keeps the database files in it. The first lookups after a start, and a slow disk, take longer than these figures.

## How do I start it?

Install the full edition without the line index, which the server does not use:

```bash
./scripts/bomlens.sh --install-match-db --match-db-from /media/usb/match-db-2027.01/full --no-match-index
```

Make a folder with a TLS certificate for the server's name and its key, and a list of the addresses that may ask. The engine runs as an unprivileged user, so that user must be able to read the files, the key included: restrict the folder on the host instead.

```text
/srv/match/cert.pem
/srv/match/key.pem
/srv/match/allow.txt      one address or network per line, for example 10.20.0.0/16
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

Leave `SCAN_WORKERS` at 1, its default in this image. With more, a part of a request that fails is left out of the answer without an error.

## Who can use it?

The engine checks no key or login. `SCAN_ALLOW_LIST` alone blocks nobody: `SCAN_BLOCK_BY_DEFAULT=true` is what refuses addresses that are not in the list, with HTTP 403. Docker can show the engine its own gateway address instead of the client's (when its userland proxy carries the connection), so check from a computer outside the list that it is refused.

For logins, keys or a limit on how many requests run at once, put a reverse proxy in front. Give the engine a host name of its own there: the client sends its requests to `/scan/direct` at the root of the host, so a path prefix such as `https://tools.example.com/match/` does not work. Allow the proxy large request bodies and at least 180 seconds for an answer. If the engine keeps its allow list, set `SCAN_TRUST_PROXY=true` so that it reads the client's address from the proxy, and let no one but the proxy reach the engine.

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

`--ui`, `bomlens-ui.bat` and the desktop app read `SCANOSS_API_URL` from their environment too. Three more settings can matter:

- `SBOM_EXTRA_CA_CERTS` names your company CA when it signed the server's certificate ([Company network](company-network.md#how-do-i-trust-my-company-ca)). Without it the scan reports that the certificate is not trusted, and identifies nothing.
- `NO_PROXY` has to name the server when the computer uses a proxy that does not reach it.
- `SCANOSS_VERSION_INDEX` names a line index file on that computer, which corrects the version of a match. The engine alone names an early release that holds a file, so the version is usually too low. Unpack `bomlens-snippet-versions.sqlite3.xz` from the index bundle of the same version as the database (`xz -dk`, 8.6 GB) and give its path. It works with `bomlens.sh`, and not with `bomlens-ui.bat` or the desktop app.

When the server does not answer, the scan gives up after about two minutes and the result says that identification was not done. It never turns to another service.

## How do I update it?

Install the new version next to the running one. The old volume stays because the server uses it, and the command says so.

```bash
./scripts/bomlens.sh --install-match-db --match-db-from /media/usb/match-db-2027.04/full --no-match-index
docker rm -f match-server
```

Start the server again with the new volume name, then check `/kb/details`. The next `--install-match-db` removes the old volume, or remove it yourself with `docker volume rm`. Tell the people who use a line index to take the new one at the same time: an index of another version names releases the database does not match.
