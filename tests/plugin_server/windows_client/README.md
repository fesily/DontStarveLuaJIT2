# Windows client integration area (reserved)

This directory is reserved for the coordinator-owned Windows private-client
fixture and pairing scripts.  Linux-side plugin_server runners do not launch a
client and do not read or copy host Steam files (`steam.pid`,
`steamclient.so`, `XDG_RUNTIME_DIR`, etc.).

Contract for later joint testing (after both fixture commits are integrated):

- The Linux server side is launched only through
  `tests/plugin_server/run_plugin_services_live.py --scenario client_ping
  --port 11998 --join-timeout 1800` (offline LAN only; fixed port conflict
  fails with no fallback).
- It prints and flushes `SVC_SERVER_READY port=<port> build=<version>` and
  writes `<evidence>/logs/client_ping_server_ready.json`; the external client
  connects independently during the join window.
- Server-side evidence requires one valid `AllPlayers` player, at least three
  real native/wrapper RTT samples and the error-contrast token; only then it
  prints `SVC_PING_STABLE userid=...` and `SVC_PING_ERROR_CONTRAST`, keeps the
  server alive for the 60-second exit grace, and reports
  `external_client_paired=true`.
- External client proof is paired separately; a missing client never counts as
  a pass.
