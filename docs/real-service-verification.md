# Real-service verification record

See the [user guide](user-guide.md#not-verified-against-real-services) for remaining verification gaps.

The TUI was tested in Windows Terminal.

The runs below up to 2026-12-05 predate the rename to Kedgr and name commands and files as they were then.

Berthy's own tests and the phase verification records (`docs/phase-*-verification.md`) ran against a real Docker Swarm, a real registry and fixtures. On 2026-11-17 the owner also ran Berthy by hand against real services:

- `berthy setup` over SSH on a real Ubuntu x86_64 server that already had Docker 28.3.2: 13 of 13 steps, and `doctor` 9 of 9. The server had a broken Swarm left by another tool, which had to be cleared with `docker swarm leave --force` first.
- Managed ingress against the real Cloudflare API: the tunnel was created, the cloudflared connector was deployed, and a route and a proxied DNS record for one hostname were created at the end of the API deploy. The app was served over HTTPS through the tunnel.
- A private image pulled from GHCR with a `read:packages` token.
- Compose deploys of PostgreSQL and Redis.
- Image deploys by tag, an update to a newer tag, and a rollback.

On 2026-12-04 the owner ran v1.0.0-rc.1 (main at `79f12488`) on two Ubuntu VMs on a LAN with Cloudflare R2 as the S3 destination:

- Only the first server ran the encrypted `pg_dump` backup (`encrypt: true`) to R2 with `berthy backup run`. It restored the backup into a scratch database with `berthy restore --exec`. The rebuilt second server used `berthy restore --exec` to restore the first server's backup from R2 into its real database, confirming that the backup key came over in the state snapshot.
- The owner ran `berthy state-backup` by hand on the first server to write a state snapshot to the `state_backup` destination in R2. On the fresh second server, `berthy state-restore` followed by `berthy setup --key-file` completed the step 15 rebuild and recovered the same key ID, secrets, tokens and history.
- Managed ingress was reapplied on the rebuilt server and reused the existing Cloudflare tunnel.
- Telegram and webhooks delivered test alerts and alerts for drift, a tunnel going down, an unreachable probe, a failed deploy and a missed job run. The rebuilt agent also delivered alerts through both channels.

On 2026-12-05 the owner ran the released v1.0.0 on the first of those VMs. Its DHCP address had changed while it was off, so it was set up again from scratch:

- `berthy setup` from the Windows v1.0.0 CLI fetched `checksums.txt` and `checksums.txt.sig` from the GitHub release, verified the signature with the release key built into the CLI, then downloaded `berthy-linux-amd64` and checked it against the signed checksum. A second run changed only `cli_key`.
- Compose deploys of PostgreSQL and Redis whose Compose files set json-file log limits, and an image deploy of the API that ran its migrations on an empty database. `doctor` reported no `compose_log_limit` warning, and `docker inspect` showed `max-size` and `max-file` on both containers.

On 2026-12-07 the owner ran the released v2.0.0 on an arm64 server, a Raspberry Pi 4 B with Raspberry Pi OS Lite (Debian 13), for the todo example's dev environment:

- `kedgr setup -e dev` from the Windows v2.0.0 CLI, as a non-root account with key login and passwordless `sudo`. Setup installed Docker 29.10.1 with the official script and installed the signed `kedgr-linux-arm64` release. `verify` passed 10 of 11 checks; the one that failed was `cluster_alerts`, because no alert channel was configured.
- Raspberry Pi OS starts the kernel with `cgroup_disable=memory`, so Docker cannot enforce memory limits there. Before setup, the owner turned the memory cgroup on by adding `cgroup_enable=memory cgroup_memory=1` to the end of the line in `/boot/firmware/cmdline.txt` and rebooting.
- Compose deploys of PostgreSQL and Redis, and an image deploy of the API from a multi-architecture image (`v1.0.21`). The API answered its health check.

On 2026-12-09 the owner ran v2.2.0-rc.1 on that Raspberry Pi and on two amd64 Ubuntu VMs on the same LAN:

- `kedgr setup -e dev` upgraded the Pi's v2.0.0 agent in place, and the API was deployed at a newer version.
- `kedgr migrate` moved the dev environment from the arm64 Pi to one of the VMs and back, with `--cleanup` after each move. The PostgreSQL data came along both ways.
- A move to the other VM, which held volumes with the same names from another install, was refused.
- The run found five problems in `kedgr migrate`, all fixed before v3.0.0.

On 2026-12-12 and 2026-12-13 the owner ran a cluster of two VPS servers at one provider: Ubuntu 26.04 with one vCPU each, joined by the provider's private network (MTU 9000) and by a Tailscale tailnet. Swarm used the private network addresses.

- With v3.0.0-rc.1, `kedgr setup` made the first server the Swarm manager and joined the second as a worker. PostgreSQL and Redis ran on the first server, with an API replica on each server. From the second server's API container, a round trip to PostgreSQL over the overlay took 0.54 ms, against 0.41 ms for a ping over the private network.
- Managed ingress ran one connector on each server. Requests through the tunnel reached one replica at a time: they follow the connector's open connection and move to another replica when that one stops.
- With `replicas: 2` and the default `start-first` order, deploys could put both API replicas on one server. Builds of `placement.every_server` and `placement.per_server` from before their merge kept one, then two, replicas on each server through deploys, restarts and a change of `per_server`. All 787 requests made through the tunnel during those runs returned 200.
- An encrypted overlay made by hand moved 200 MB between containers on the two servers at about 107 MB/s, against 190 to 260 MB/s unencrypted. It needed ESP (IP protocol 50) allowed between the servers. With Ubuntu's `docker.io` 29.1.3 on one server and Docker CE 29.10.2 on the other, the encrypted overlay passed no traffic and Docker logged nothing; the same build on both servers fixed it. That is why `preflight` refuses a server whose Docker build differs from the agent server's.
- With v3.0.0-rc.2, set up from scratch on both servers, the agent API and `kedgr node` listened only on the servers' Tailscale addresses (`kedgr_address`), while Swarm stayed on the private network. Setup created the shared network encrypted, and its `network` check passed when the second server joined. `doctor` reported the same Docker build on both servers. The API ran one replica on each server, and its migrations ran. A capture on the first server's private interface, while the second server's replica answered requests, held 215 ESP packets and no plain VXLAN packet. Managed ingress created a new tunnel with a connector on each server, and the app answered over HTTPS.
- The second server's first rc.2 setup run stopped at the `node` step, because its firewall dropped port 7711 on the tailnet interface, and setup said that `kedgr-node` did not come up. v3.0.0 names the address and port to allow instead; that message has not been seen on a real server.

On 2026-12-13 and 2026-12-14 `kedgr setup` upgraded two running installs in place to v3.0.0-rc.2: a single server whose agent serves two projects, and the Pi, from v2.2.0-rc.1. On the Pi the API was then deployed at a newer version; its migrations kept the existing rows, and a `kedgr dump` job ran.

On 2026-12-14 the owner ran v3.0.0-rc.3, then the released v3.0.0:

- `kedgr migrate` with `--host` moved the Pi's dev environment to an amd64 VM and back, with `--cleanup` after each move. After each move `doctor` reported no drift, the next plan kept the PostgreSQL container, and every row was still there.
- `kedgr setup -e dev` from the released v3.0.0 CLI upgraded the Pi's agent in place. It downloaded the release and verified its checksum, kept the key and tokens, and `doctor` reported no drift.

On 2026-12-15 the pinned Trivy v0.77.0 Linux amd64 binary was smoke-tested in WSL with Kedgr revision `2e0e474a`:

- The database update took 16 seconds. The persistent private cache occupied about 2.0 GB afterwards.
- A scan by full immutable local image ID took 7.5 seconds and accepted 12 findings for that exact ID.
- One scan peaked at about 300 MB of temporary space. After success, failure and cancellation, 0 bytes remained in the invocation temporary directories.

These observations describe this smoke run, not a resource limit or a guarantee for other images or hosts. The run does not establish production-server or arm64 behavior. Cache size and temporary export space are separate costs. Priority settings reduce contention but cannot guarantee zero service impact; Docker daemon work can run outside the scanner's priority settings, and Linux I/O scheduler support varies.

Latency measurement: to be added
