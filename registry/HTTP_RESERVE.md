# Personal HTTPS reserve registry primitive

This is an opt-in component, not a deployed or automatically configured HTTPS proxy.
On the live authoritative daemon, configure GARLIC_HTTP_RESERVE_AUDIENCE and
the existing GARLIC_SUBSCRIPTION_DB. Use the daemon's native TLS listener,
not a plain HTTP listener. An upstream-forwarding node cannot issue or verify
locally. No configuration is enabled by default. Existing manual proxy entries
and the subscription export never use these grants.

The signed-device issuance endpoint is POST /v1/reserve/http/issue. It accepts
JSON installation_key, nonce, signature (raw byte fields, base64url without
padding) and expires_at (integer Unix seconds). It returns audience, username,
password and expires_at over TLS with Cache-Control: no-store. The HTTPS proxy
uses HTTP/1.1 authority-form CONNECT with Proxy-Authorization: Basic and does
not change the HTTP/2 TrustTunnel path. POST /v1/reserve/http/revoke requires
the existing subscriber bearer token and a hex device_id that belongs to that
subscription; it only revokes this audience. The proxy polls authorization
every two seconds while a tunnel remains open. Device apps still need
automatic discovery, grant refresh, and proxy connector integration.

1. Choose a unique audience for each HTTPS proxy listener in trusted service
   config (e.g. fixture-a/http). Supply the approved audience, address and pin
   as signed nonsecret metadata to eligible installations. Only a local
   operator can opt in a paired installation through registry-http-reserve.
2. The client generates a cryptographically random 32-byte nonce. Sign the
   domain **Garlic personal HTTPS reserve v1** followed by one NUL byte, then
   the 32-byte installation public key, the 32-byte nonce, the signed 64-bit
   Unix-seconds expiration encoded in big-endian order, then exact UTF-8 bytes
   of the configured audience. The expiration may be at most 45 seconds
   ahead. This signature is distinct from subscription-view and pairing.
3. At the authenticated authority, take the audience from the approved
   catalog, never from an arbitrary client hostname, URL or Host header.
   Decode a bounded proof, call http_reserve::issue, and return the credential
   only over authenticated TLS with Cache-Control: no-store. Never log the
   proof request, response, Proxy-Authorization or credential. Treat the
   returned 120-second grant as in-memory session state.
4. Only an independently authenticated HTTPS listener receives the Basic
   header. It calls http_reserve::verify_basic with its configured audience,
   fixed username garlic-reserve and the issued password. Verification must
   query the current authority; if it is unavailable deny access. It must not
   consult a copied registry or an old subscription snapshot.
5. The listener must periodically recheck established tunnels and close them
   on revoke/expiry, not just validate new CONNECT requests. Issuing another
   token invalidates the previous grant for the same installation+audience.
   Revoking that grant affects no other installation or audience. Revoking
   the device itself denies issuance and verification for every audience.

Only the digest of each grant and the short-lived nonce digest are stored.
The command-line operator tool never handles a private key or credential.
This component does not choose proxy URLs, enable a service, reveal a
credential in a snapshot, or configure a live node.
