# dns-backend-doh

DNS over HTTPS (RFC 8484) for [dns-protocol](https://github.com/egao1980/dns-protocol).
Each query is an `application/dns-message`, POSTed or sent with GET as
`?dns=<base64url>`, over [http-backend-async](https://github.com/egao1980/http-backend-async)
on libuv: HTTP/2 when the server offers it, else HTTP/1.1 keep-alive. It
works with public resolvers and with private ones that want a token or a
client certificate (NextDNS, Cloudflare Zero Trust, your own).

```lisp
(asdf:load-system "dns-backend-doh")

;; A private resolver: a token, a pinned key, bootstrap addresses.
(let ((r (dns-backend-doh:make-doh-resolver
          '(("https://doh.example.net/dns-query{?dns}"
             :addresses ("192.0.2.53" "2001:db8::53")
             :token "my-api-token"
             :pins ("8+K/rm50l22vlC0uui46wR47+zPvK9pKcrbTB/akhdU="))))))
  (dns-protocol:resolve "intranet.example.net" :a :resolver r))

;; Public ones, failing over in order.
(dns-backend-doh:make-doh-resolver
 '(("https://cloudflare-dns.com/dns-query" :addresses ("1.1.1.1" "1.0.0.1"))
   ("https://dns.quad9.net/dns-query" :addresses ("9.9.9.9" "149.112.112.112"))))
```

Loading the system does not touch `*dns-resolver*`; bind or set it to a DoH
resolver to make it the default. If `http-backend-async:*event-backend-maker*`
is unset, loading sets it to libuv.

## Servers

A server is a URL, a list `(url :addresses (…) :pins (…) :headers (…) :token "…" :method :get)`,
or a `doh-server` (`make-doh-server`).

- URL: `https://…`, or an RFC 8484 URI template with `{?dns}` / `{&dns}`.
- `:addresses`: bootstrap IPs. The resolver's host name needs no plain DNS
  lookup; it still goes in SNI, the certificate check and the Host header.
- `:token`: `Authorization: Bearer …`. `:headers`: any other headers, an
  alist (API keys). Values may be `http:make-secret`s; they stay out of logs.
- `:pins`: SPKI SHA-256 pins, base64 (the RFC 7469 form). The server's key
  must be one of them. `spki-pin` computes one from a certificate file or
  DER octets; it matches
  `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.
- `:method`: `:post` or `:get` for this server.
- `:certificate-address`: an IP the certificate must also list as an IP
  address entry (the URL's host is still checked) *(0.3.0)*.

## Designated resolvers (DDR, RFC 9462)

`dns-protocol:make-designated-resolver` on a `doh-designation` (from
`discover-designated-resolvers` or `make-ddr-resolver`) gives a
`doh-resolver` for `designation-url`, dialled at `designation-addresses` *(0.3.0)*:

- `:verified`: privacy `:strict` whatever `:privacy` says; the certificate
  must list the plain resolver's IP (`designation-resolver-address`), else
  `dns-tls-authentication-error` and nothing is sent.
- `:opportunistic`: privacy `:opportunistic`, dialled at the plain resolver's
  IP only; a failed check goes on with a `dns-privacy-downgrade`.
- Other keys go to `make-doh-resolver` (`:ca-file`, `:method`, `:timeout`…).

```lisp
(make-ddr-resolver plain "192.168.1.1")   ; DoH when the network designates it
```

## Options (`make-doh-resolver`)

| Key | |
|-----|--|
| `:method` | `:post` (default) or `:get` |
| `:ca-file` | trust these CAs instead of the OS store |
| `:certificate`, `:key`, `:password` | client certificate (mutual TLS) |
| `:pins`, `:headers`, `:token` | for every server without its own |
| `:http-version` | `:auto` (default), `:http/1.1`, `:http/2` |
| `:padding` | query padding block, default 128 (RFC 7830 / 8467); NIL for none |
| `:privacy` | `:strict` (default) or `:opportunistic` |
| `:fallback` | plain resolver for opportunistic mode |
| `:cache` | `nil` (default), `t` or a `dns-protocol:dns-cache`: dns-protocol's answer cache *(0.2.0)*; an answer is kept no longer than its HTTP freshness: `max-age` less `Age`, not at all for `no-store`, `no-cache` or `max-age=0` (RFC 8484 §5.1) *(0.3.1)* |
| `:timeout`, `:attempts`, `:lifetime`, `:rotate`, `:search`, `:ndots` | as `dns-protocol:server-resolver` |

Queries go out with id 0 (RFC 8484 §4.1, friendlier to HTTP caches); the
answer gets the caller's id back. The failover across servers, retries,
search list, padding and privacy modes are dns-protocol's `server-resolver`
(0.3.0); this backend implements its `resolver-exchange`.

**Privacy.** Strict mode (RFC 8310 §5): a server that does not authenticate
is a failure; the query never goes out in clear, and a `:fallback` is an
error. Opportunistic mode, only when asked: an authentication failure goes on
over HTTPS without the check, and when every server failed the `:fallback`
resolver is asked. Each step warns with `dns-privacy-downgrade`.

## Conditions

dns-protocol's:

- `dns-http-error`: a status other than 200 (401 for a missing token), or a
  body that is not `application/dns-message`. Slots: status, content type.
- `dns-tls-authentication-error`: untrusted chain, wrong name.
- `dns-tls-pin-error`: the key is not pinned (slots: pins, actual).
- `dns-tls-error`, `dns-transport-error` (refused, mutual TLS refused),
  `dns-timeout`.

Each failed exchange is announced with `dns-exchange-failed` (restart
`try-next-server`, `retry-exchange`, `use-value`); when every server failed, `dns-no-nameservers` lists them.

## Tests

A loopback DoH server inside the suite: an http-server-protocol router on
Hunchentoot (mutual TLS through `:ssl-client-ca`) and on the HTTP/2 backend,
with a test CA in `tests/certs/`. Covered: POST and GET, URI templates, id 0,
padding on the wire, keep-alive and HTTP/2 reuse, token (401 without),
content type, 404, wrong name, untrusted CA, pins, mutual TLS, failover from
a dead server, strict and opportunistic mode, search list, answer cache and HTTP max-age, designated
resolvers (verified, wrong IP, opportunistic).

dnspython's DoH client (`uv run --with dnspython[doh] --with h2`) queries
the same server over HTTP/1.1 and HTTP/2.

Live queries to Cloudflare and Quad9 (POST and GET) only with
`DNS_LIVE_TESTS=1`.

## Not yet

- Oblivious DoH (RFC 9230), DNS over QUIC (RFC 9250).

## Changes

- 0.3.1: the answer cache honours `cache-control` (`max-age`, `Age`, `no-store`, `no-cache`) through dns-protocol's `resolver-response-lifetime` (#5); dns-protocol 0.12.0 floor.
- 0.3.0: `make-designated-resolver` for `doh-designation`, `:certificate-address` (#7); dns-protocol 0.11.0, cl-stack-ssl 3.5.9.23 floors.
- 0.2.0: `:cache` (#5); no `:backend` next to `:client`, http-protocol 0.5.5 and dns-protocol 0.9.0 floors (#1).
- 0.1.0: first release.
