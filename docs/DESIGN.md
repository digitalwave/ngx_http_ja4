# Design notes

`README.md` says what the module does; this file records how, and what was
checked on the way.

## History

The parser comes from mod_tls_ja4, see its `docs/DESIGN.md`. The module was
written from the nginx and OpenSSL sources and the experience with a prototype.
No other JA4 implementation was opened.

## Facts checked

- nginx creates the `SSL_CTX` of a server while merging the server
  configurations, which is before the `postconfiguration` of any module. So the
  order of modules does not matter.
- A new `SSL` takes the message callback over from its `SSL_CTX`.
  `SSL_set_SSL_CTX()`, which nginx calls when SNI selects another server, leaves
  it alone.
- nginx disables renegotiation, so after the handshake no ClientHello arrives.
- The connection of an HTTP/2 stream is a copy of the real one, with the same
  `ssl`.
- With OpenSSL's own QUIC API (seen with nginx 1.30.6 and 1.31.12), the callback
  also runs for QUIC connections. In nginx's compatibility layer (1.26.3) it does
  not, because nginx sets its own one on every `SSL`. HTTP/3 works in both cases.
- A QUIC connection has the type `SOCK_DGRAM`, but its streams, and so the
  requests, have `SOCK_STREAM`. `c->quic` tells them apart; it exists from 1.25.
- `dlopen()` returns the library that is already loaded under the same name, even
  if the file was replaced. This is why an update needs a restart.

## Decisions

**Message callback.** Rejected: `SSL_CTX_set_client_hello_cb()`, which nginx uses
itself since 1.30 at the latest; reading the socket with `MSG_PEEK`, because a
ClientHello can arrive in pieces; a patch to nginx.

**Every server gets the callback** if one has `ja4 on`. The ClientHello arrives
before nginx knows the server. The request's server then decides about the
variables, as in mod_tls_ja4.

**Storage.** The result is in the connection's pool and attached to the `SSL`
with an ex_data index. The pool outlives the `SSL`. The index is allocated once
per loaded module; removing the module and loading it again by reloads uses up
one more each time, which is harmless.

**No index, no start.** If OpenSSL has no ex_data index left, nginx refuses the
configuration. A reload then keeps the old one.

**Raw form always computed.** It adds nothing measurable to the 2 microseconds.

**Not changeable.** `set $ja4 ...` is a configuration error.

**SSLv2-format hello.** OpenSSL 3.x can accept one. It has no JA4, so the status
is `missing`.

**HTTP/3.** Variables stay empty, as with `ja4 off`. A fingerprint for it (`q`)
may come later.
