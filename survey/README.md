# What popular apps and libraries do with a fake server

I tested the apps on 25 December 2026, and n8n and the libraries on 26 December 2026, with decoyserver 0.1.0. All passwords were made up, and the containers couldn't reach the internet.

| Table | Content |
|---|---|
| [apps.txt](apps.txt) | Nine apps that people host themselves, with their database settings |
| [libraries.txt](libraries.txt) | 69 setups of common libraries in six languages |

## Eight of nine apps gave the password to a fake server

I chose well-known open-source apps with a Postgres setting. For eight of them, I turned on encryption in the way that their settings offer. The Nextcloud installer doesn't ask for it, so I ran it as it comes.

Umami checks the server at its first connection. Then it runs `prisma migrate deploy`, which reads the same address and doesn't check. The table shows that as `conn 2`.

n8n opened 2 connections, and both refused the fake servers. It gets STOP and not GOOD, because it creates and reads its own tables at the start, and my server doesn't have them.

I used the newest image of each app on that day:

| App | Image |
|---|---|
| Grafana | `grafana/grafana@sha256:5733544633c2af3000acf7cb689848aaa9a87f8562d15e3f27b3f0f1341263a7` |
| Gitea | `gitea/gitea@sha256:619803f3608fee9d3689e7747343f09ca341230a0c32122740802609b097fa3d` |
| Miniflux | `miniflux/miniflux@sha256:7dee4a95e5b8a954f95568d5ac9dac4571e7ff41a4432cbe9d59d5f8e4b0a58a` |
| Metabase | `metabase/metabase@sha256:ef2ed8822dde202d6aaf4d24dcf25db723bf65c02b6e7cfdcadb464e2ee8428e` |
| Keycloak 26.8.4 | `quay.io/keycloak/keycloak@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165` |
| Vaultwarden 1.38.0 | `vaultwarden/server@sha256:56a42f2a8c00a9cdc4ba9e4bcbbe752799d2fa602544b380aa487ca1013ff950` |
| Nextcloud | `nextcloud@sha256:5595ae2387a168ecb18f68deb26bd6d18da38e10da689a1b229cc74a231a40cc` |
| n8n 3.7.6 | `n8nio/n8n@sha256:159f0a34add1ebc16dfc788997f2c2d7efafc505527ce735564245520df7d7b4` |
| Umami | `ghcr.io/umami-software/umami@sha256:3a7d6bc4a873db874c0674fd38cddb2507d416dc7beccacd19e2d196d02222a0` |

## The library rows are examples, and not a share of all apps

Rows with `fixed` in their name use the setting that checks the server. The other rows use a default, or a setting from the guide of the library. I chose the setups, so don't read the totals as a share of all apps.

`java-pg-ssl-true` gets STOP, because it doesn't trust the test authority. So it couldn't log in to the right server either.

## Run it again

You need Docker, Python 3.10 or newer, and about 25 GB of space.

```sh
python3 survey/run.py apps
python3 survey/run.py libraries
python3 survey/run.py libraries django    # only some rows, printed and not saved
```

The images and libraries are the newest ones on the day of your run, so your answers can differ from mine.
