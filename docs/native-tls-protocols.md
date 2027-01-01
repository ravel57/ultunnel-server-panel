# Native TLS protocols in the Ultunnel fork

The panel embeds AnyTLS, ShadowTLS v3 and TrustTunnel servers in its Go process.
No additional server binary is needed. Existing AmneziaWG 3.1, TUIC v5, MASQUE
and Hysteria 2 / Gecko support is preserved.

| Protocol | Transport | Client export |
| --- | --- | --- |
| AnyTLS | TLS/TCP, multiplexed TCP and UDP over TCP | `anytls://`, Mihomo |
| ShadowTLS v3 | TLS camouflage with inner `chacha20-ietf-poly1305` Shadowsocks; UDP over TCP | `ss://` with the `shadow-tls` plugin, Mihomo |
| TrustTunnel | HTTP/2 over TLS; optional HTTP/3 on the same UDP port; TCP and UDP | Official `tt://?` version 2 deep link, Mihomo |

In **Inbounds → Add**, select the protocol and open its Protocol tab.
For AnyTLS and TrustTunnel, supply a certificate and private key as PEM text or
paths on the machine hosting the inbound. Set the TLS server name used by
clients to validate the certificate. Certificates must be trusted by the client;
exports never disable certificate verification.

ShadowTLS requires a reachable TLS 1.3 handshake server (`hostname:port`), its
certificate name as SNI, and an inner Shadowsocks password. The inner password
is shared by that inbound; each panel client has a separate ShadowTLS password.
The server always uses ShadowTLS version 3 with strict mode enabled.

TrustTunnel always accepts HTTP/2. Enabling HTTP/3 also binds UDP on the inbound
port and exports the HTTP/3 preference. The `_check` and `_udp2` streams are
implemented. ICMP tunneling (`_icmp`) is not implemented and returns 501.

Attach clients using the existing Clients page. Passwords must be distinct
within an AnyTLS or ShadowTLS inbound. TrustTunnel uses the client's email as
its username and permits the same password for different usernames. Emails
must contain 1–255 UTF-8 bytes and must not contain a colon.

Decrypted traffic passes through a password-protected loopback Xray SOCKS
inbound, retaining the original inbound tag and authenticated client email.
Existing Xray routing and TCP/UDP traffic accounting apply. Relay ports share
the existing TUIC range, 64001–65000; port collision checks cover all four
protocols. There is no direct-egress fallback when Xray is unavailable.

Client quotas and expiry use the panel's existing traffic checks. Changes to
credentials, clients or certificates rebuild only the affected native listener
and close its established sessions, including revoked clients' sessions.
Concurrent IP limits are enforced by the native listener using actual source
addresses. Xray's access log sees the internal loopback connection, not the
original source address.

Use this fork's 3.12.0-or-newer build on both master and nodes. Older stable
nodes are rejected by the protocol version gate. Local file paths are resolved
on the hosting node. As with existing protocols, development-version nodes
follow the panel's existing development-build compatibility policy.

These protocols are exported in raw subscriptions and Mihomo subscriptions.
Xray JSON subscriptions omit them because upstream Xray cannot instantiate
these outbound protocols. For ShadowTLS, use a client supporting the
Shadowsocks `shadow-tls` plugin and UDP-over-TCP; a plain Shadowsocks client is
not sufficient.

References: [AnyTLS](https://github.com/anytls/sing-anytls),
[ShadowTLS v3](https://github.com/ihciah/shadow-tls/blob/master/docs/protocol-v3-en.md),
[TrustTunnel protocol](https://github.com/TrustTunnel/TrustTunnel/blob/master/PROTOCOL.md),
[TrustTunnel deep links](https://github.com/TrustTunnel/TrustTunnel/blob/master/DEEP_LINK.md).

## Naive (3.13.0 and newer)

Select `naive` in the inbound form and provide a TLS certificate and private key
(PEM text or paths on the hosting node), the certificate server name and clients.
Each client authenticates with its email as username and its password. HTTP/1.1
and HTTP/2 CONNECT support Naive padding; HTTP/3 can be enabled on the same UDP
port. UDP traffic uses UDP-over-TCP v2 through the authenticated stream.

Clients use `naive+https://` links from the existing raw subscription or QR dialog.
The optional `quic=1` query flag selects HTTP/3 in supporting clients. Naive is
omitted from Xray JSON and Clash subscriptions, whose outbound schemas do not
provide a portable Naive representation. Use this fork's 3.13.0 or newer on nodes
hosting Naive. Traffic, quotas, expiry and client removal use the existing native
TLS proxy manager and Xray relay; no external Caddy or sing-box server is required.

## olcRTC

Create an `olcrtc` inbound with a room ID or link, provider and transport.
Managed provisioning accepts these settings through `POST /panel/api/inbounds/provision`
and defaults to Jitsi with `datachannel`. It reuses the same inbound on a matching retry.
The room must already exist and permit the olcRTC peers to join.

Each attached client has a separate 32-byte hexadecimal key. The server joins the
room when an enabled client is attached and sends egress through Xray's authenticated
loopback SOCKS relay under the inbound tag. The displayed inbound port serves local
per-key metrics. Clients connect using the room and their key. Changing the room
or active key set restarts the server session. UDP can be enabled for a compatible
provider using `datachannel` or `vp8channel`.

The admin panel exports olcRTC as sing-box JSON with `type: olcrtc`. Configure any
provider account token on the server side. This integration meters traffic reported
by olcRTC per key. Client IP limits are unavailable for this protocol.
