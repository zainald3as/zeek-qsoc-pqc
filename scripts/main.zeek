##! QuantumSOC: detect silent post-quantum downgrades (TLS and SSH).
##!
##! Rule: the client OFFERED a post-quantum key exchange, but the server
##! NEGOTIATED a classical one. A downgraded session looks exactly like a normal
##! classical session unless the offer is compared with the result.
##!
##! Asset scoping: modern clients (OpenSSL 3.5+, browsers) offer hybrid ML-KEM
##! to EVERY server, so on classical-only servers every session would raise a
##! notice. Fill expected_pqc_hosts / expected_pqc_ports with the servers that
##! SHOULD deliver PQC; leave both empty to alert everywhere.

@load base/protocols/ssl
@load base/protocols/ssh
@load base/frameworks/notice

module QSOC;

export {
    redef enum Notice::Type += { PQC_Downgrade, SSH_PQC_Downgrade };

    ## TLS named-group codes for ML-KEM and hybrid ML-KEM (IANA TLS Supported Groups):
    ## MLKEM512/768/1024, SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024.
    const pqc_groups: set[count] = { 0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED } &redef;

    ## SSH post-quantum / hybrid key exchanges (mlkem768x25519-sha256, sntrup761x25519-sha512, ...).
    const pqc_ssh_kex = /mlkem|sntrup/ &redef;

    ## Servers expected to deliver PQC. Empty = no host filter.
    const expected_pqc_hosts: set[addr] = {} &redef;

    ## Server ports expected to deliver PQC. Empty = no port filter.
    const expected_pqc_ports: set[port] = {} &redef;
}

redef record SSL::Info += {
    ## Did the ClientHello offer at least one post-quantum group?
    client_offered_pqc: bool &log &default=F;
};

redef record SSH::Info += {
    ## Did the client's KEXINIT offer a post-quantum key exchange?
    client_offered_pqc: bool &log &default=F;
};

global offered_pqc: set[string];
global ssh_offered: set[string];
global ssh_noticed: set[string];

function expected_pqc(c: connection): bool
    {
    if ( |expected_pqc_hosts| > 0 && c$id$resp_h !in expected_pqc_hosts )
        return F;
    if ( |expected_pqc_ports| > 0 && c$id$resp_p !in expected_pqc_ports )
        return F;
    return T;
    }

function mark(c: connection)
    {
    if ( c?$ssl && c$uid in offered_pqc )
        c$ssl$client_offered_pqc = T;
    }

# ---------------------------------------------------------------- TLS
event ssl_extension_elliptic_curves(c: connection, is_client: bool, curves: index_vec)
    {
    if ( ! is_client )
        return;
    for ( i in curves )
        {
        if ( curves[i] in pqc_groups )
            {
            add offered_pqc[c$uid];
            break;
            }
        }
    }

event ssl_established(c: connection)
    {
    mark(c);
    if ( c$uid !in offered_pqc || ! c?$ssl || ! c$ssl?$curve )
        return;
    if ( /MLKEM/ in c$ssl$curve || ! expected_pqc(c) )
        return;
    NOTICE([$note=PQC_Downgrade, $conn=c,
            $msg=fmt("Client offered post-quantum key exchange but the server negotiated %s", c$ssl$curve),
            $sub=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

event connection_state_remove(c: connection)
    {
    mark(c);
    # QUIC / HTTP/3: only the Initial packets (ClientHello, ServerHello) can be decrypted by a
    # passive sensor, so Zeek never sees the handshake finish (established = F) and the
    # ssl_established check above never runs. Decide from the ServerHello's chosen group instead.
    if ( c$uid !in offered_pqc || ! c?$ssl || c$ssl$established || ! c$ssl?$curve )
        return;
    if ( get_port_transport_proto(c$id$resp_p) != udp || /MLKEM/ in c$ssl$curve || ! expected_pqc(c) )
        return;
    NOTICE([$note=PQC_Downgrade, $conn=c,
            $msg=fmt("QUIC client offered post-quantum key exchange but the server selected %s", c$ssl$curve),
            $sub=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

# ---------------------------------------------------------------- SSH
# Priority -5: runs after Zeek's SSH script has set c$ssh$kex_alg.
event ssh_capabilities(c: connection, cookie: string, capabilities: SSH::Capabilities) &priority=-5
    {
    if ( ! capabilities$is_server )
        {
        for ( i in capabilities$kex_algorithms )
            {
            if ( pqc_ssh_kex in capabilities$kex_algorithms[i] )
                {
                add ssh_offered[c$uid];
                break;
                }
            }
        }
    if ( c$uid !in ssh_offered || ! c?$ssh )
        return;
    c$ssh$client_offered_pqc = T;
    if ( ! c$ssh?$kex_alg || c$uid in ssh_noticed || pqc_ssh_kex in c$ssh$kex_alg || ! expected_pqc(c) )
        return;
    add ssh_noticed[c$uid];
    NOTICE([$note=SSH_PQC_Downgrade, $conn=c,
            $msg=fmt("SSH client offered post-quantum key exchange but the server negotiated %s", c$ssh$kex_alg),
            $sub=fmt("%s:%s", c$id$resp_h, c$id$resp_p)]);
    }

event connection_state_remove(c: connection) &priority=-10
    {
    delete offered_pqc[c$uid];
    delete ssh_offered[c$uid];
    delete ssh_noticed[c$uid];
    }
