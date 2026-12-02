# zeek-qsoc-pqc

Detects **silent post-quantum downgrades** in TLS and SSH.

A downgraded session (client offered ML-KEM, server chose classical) looks exactly like a normal
classical session in `ssl.log`. This package compares what the client **offered** with what the
server **negotiated**:

- adds `client_offered_pqc` (bool) to `ssl.log` and `ssh.log`
- raises `QSOC::PQC_Downgrade` (TLS) and `QSOC::SSH_PQC_Downgrade` (SSH) in `notice.log`

Covers the six TLS PQC groups (MLKEM512/768/1024, X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024) and SSH `mlkem*` / `sntrup*` key exchanges.

## Install

    zkg install https://github.com/zainald3as/zeek-qsoc-pqc
    # or: zeek -C -r capture.pcap ./scripts

## Asset scoping (recommended)

Modern clients (OpenSSL 3.5+, Chrome, Firefox) offer hybrid ML-KEM to **every** server, so without
scoping every classical server raises a notice. List the servers that should deliver PQC:

    redef QSOC::expected_pqc_hosts += { 10.0.0.5 };
    redef QSOC::expected_pqc_ports += { 443/tcp, 22/tcp };

Leave both empty to alert everywhere.

## Evaluation (QuantumSOC lab, Dec 2026)

| Test | This package | zeek-pqc (public) |
|---|---|---|
| Silent TLS downgrades in attack PCAPs | 38/38 | 0/38 |
| PQC groups recognised (OpenSSL 3.6 client) | 18/18 sessions | – |
| SSH downgrades (OpenSSH 10) | 3/3, 0 false on 3 PQ sessions | – |
| Flood load (~350 handshakes/s) | 45,290/45,290 logged | – |

## Limits

- QUIC / HTTP/3 (v1.1.0): decided from the ServerHello in the QUIC Initial packets, because a passive sensor never sees a QUIC handshake complete.
- Encrypted Client Hello (ECH) is not covered.
- Detects a downgrade that happened; it cannot tell a malicious downgrade from a misconfigured server.

Authors: Zain Aldaas, Zahra Ibrahim (RIT Dubai, CSEC-490 QuantumSOC). Licence: BSD-3-Clause.
