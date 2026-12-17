# ngx_http_ja4

An nginx module that computes the JA4 fingerprint of TLS clients and provides it
as variables, for logging, for `map`, `if` and `limit_req`, and for backends.

This is an independent project. It is not affiliated with, endorsed by or
sponsored by FoxIO. JA4 is a trademark of FoxIO. There is a sister module for
Apache httpd: [mod_tls_ja4](https://github.com/digitalwave/mod_tls_ja4).

## What it covers

JA4 for incoming TLS over TCP, with HTTP/1.x and HTTP/2. Not covered:

- HTTP/3: these requests have no fingerprint, see [Blocking](#blocking)
- the `stream` and `mail` modules, and connections from nginx to backends
- the original-order variants (`JA4_o`, `JA4_ro`)
- all other JA4+ methods (JA4S, JA4H and so on). They are under a different
  licence, the FoxIO License 1.1, and will not be added.

A JA4 fingerprint describes a TLS stack, not an application. Different programs
that use the same library can share one, it changes when a client is updated,
and a client can imitate another one. Use it as one signal among others.

## Build

Requires nginx 1.22.1 or later with `--with-http_ssl_module`, and OpenSSL 3.0 or
later. Other TLS libraries are not supported. nginx needs no patch.

On Debian 12 or later and Ubuntu 24.04 or later, for the nginx of the
distribution:

```sh
sudo apt install nginx-dev libssl-dev gcc make
make
sudo make install
```

For another nginx, unpack the source of **exactly the same version**, and name
both:

```sh
make NGINX_BIN=/usr/sbin/nginx NGINX_SRC=/path/to/nginx-1.30.6
sudo make install NGINX_BIN=/usr/sbin/nginx
```

`make` takes the build options from nginx itself. Without the `Makefile`, use
nginx's own way: `./configure --with-compat ... --add-dynamic-module=/path/to/ngx_http_ja4`
(or `--add-module`) with the options `nginx -V` prints.
That is also the way if nginx was configured with relative paths, such as
`--with-openssl=../openssl`, which `make` cannot use.

nginx refuses a module that was built for another version, so run `make` and
`make install` again after every nginx update. After replacing the file of a loaded module, **restart**
nginx: a reload keeps using the old one.

## Configuration

Load it in the main context, at the top of `nginx.conf`:

```nginx
load_module modules/ngx_http_ja4_module.so;
```

| Directive | Context | Default | Meaning |
|---|---|---|---|
| `ja4 on \| off;` | `http`, `server` | `off` | Give the variables a value for requests of this server |

| Variable | Value |
|---|---|
| `$ja4` | the fingerprint, if the status is `ok` |
| `$ja4_raw` | the raw form (`JA4_r`), if the status is `ok` and it is not longer than 4096 bytes |
| `$ja4_status` | see below |

| `$ja4_status` | Meaning |
|---|---|
| `ok` | fingerprint available |
| `oversize` | the ClientHello is larger than 16384 bytes |
| `error` | a ClientHello was seen, but processing it failed; the reason is in the error log at level `info` |
| `missing` | the module never saw a usable ClientHello. Also if the `stream` module terminated TLS and passed the connection on with `pass` |
| empty | `ja4 off`, plain HTTP or HTTP/3 |

The server that handles the *request* decides, not the one chosen by SNI. A
client can send a `Host` that differs from its SNI, or one that matches no
server and so ends up in the default server. Turn the module on there as well;
`ja4 on;` in `http` covers everything. If it is on anywhere, the module looks at
the ClientHello of every TLS connection, which takes about two microseconds. If
it is on nowhere, it does nothing.

All requests of a connection have the same values. Requests that nginx refuses
with 400 have them, too.

### Log

```nginx
log_format ja4 '$remote_addr [$time_local] $server_name "$request" $status '
               '$ja4_status $ja4 $ssl_protocol $ssl_cipher "$http_user_agent"';
access_log /var/log/nginx/ja4.log ja4;
```

`$ssl_protocol` and `$ssl_cipher` are nginx's own variables, and do not depend on
`ja4 on`. They show what client and server agreed on, while the fingerprint
describes what the client offered.

A `server` with an `access_log` of its own does not inherit those of `http`. To
keep the usual log, repeat its line there.

### Blocking

```nginx
map $ja4 $ja4_listed {
    default 0;
    include /etc/nginx/ja4-deny.map;    # lines like: t13d1516h2_8daaf6152771_e5627efa2ab1 1;
}

server {
    ...
    ja4 on;
    if ($ja4_listed) {
        return 403;
    }
}
```

Limiting requests per fingerprint and address:

```nginx
limit_req_zone $ja4$binary_remote_addr zone=ja4:10m rate=10r/s;
```

Before you block anything:

- Log first, and look at who matches. A fingerprint identifies client software,
  not a user: blocking the one of a common browser or of a package manager
  blocks everybody who uses it.
- **A client can avoid having a fingerprint**, and then matches no list. It only
  has to send a ClientHello of more than 16384 bytes, which nginx accepts
  (`oversize`), or to use HTTP/3 if the site offers it (`listen ... quic`). See
  below for a rule against this.
- `limit_req` and `limit_conn` do not count requests with an empty key. So do not
  use `$ja4` as the whole key, unless that is what you want.
- The fingerprint of a client changes when it resumes a session, because the
  ClientHello then has one more extension: `t13d0311...` becomes `t13d0312...`.
  Lists need both. This is a property of JA4.
- Behind a proxy or CDN that terminates TLS, the fingerprint is that of the
  proxy.

To refuse requests without a fingerprint as well:

```nginx
map $ja4_status $ja4_unknown {
    default 1;
    ok      0;
}

server {
    ...
    if ($ja4_unknown) {
        return 403;
    }
}
```

This also refuses everything over HTTP/3 and plain HTTP, and everything in
servers with `ja4 off`, because the status is empty there.

### Passing it to a backend

```nginx
location / {
    proxy_set_header X-JA4        $ja4;
    proxy_set_header X-JA4-Status $ja4_status;
    proxy_pass http://127.0.0.1:8080;
}
```

This replaces headers of the same name from the client, and removes them if the
variable is empty. Three things are up to you:

- A `location` with any `proxy_set_header` of its own inherits none from the
  outside. There, a header that the client **forged** reaches the backend. Repeat
  both lines in every such `location`.
- With `underscores_in_headers on` (the default is `off`), a client can also send
  `X_JA4`, which many applications cannot tell from `X-JA4`. Leave it off.
- The backend must accept requests from nginx only, or anybody can send it the
  header directly.

Apache with ModSecurity v2 as the backend then sees `REQUEST_HEADERS:X-JA4`.

## Limits

- OpenSSL has one message callback per connection, and this module uses it. It
  does not work together with another module that does the same.
- Encrypted ClientHello (`ssl_ech_file` with OpenSSL 4.0) is not tested.
- If OpenSSL rejects a ClientHello, the handshake fails and there is no request.

## Tests

```sh
make check          # parser, with ASan and UBSan
make fuzz           # libFuzzer, needs clang; FUZZ_TIME=60 (seconds)
make integration    # private nginx instances on loopback
make cppcheck       # static analysis, needs cppcheck
make compare-parser # against a checkout of mod_tls_ja4 next to this one
```

`make integration` must not run as root. It needs Python 3, the `openssl`
command and, for some cases, curl with HTTP/2 and HTTP/3. `make
integration-asan` runs the same tests with a sanitized module.

The parser, its tests and its fuzzer are maintained in mod_tls_ja4 and copied
here unchanged. Please send changes to them there.

## Security reports

Please do not open a public issue for a vulnerability. If you found anything,
please send it to modsecurity@digitalwave.hu.

## Author and licence

Author and maintainer: Ervin Hegedus <airween@digitalwave.hu>

Copyright 2026 Digitalwave Hungary Ltd. Licensed under the Apache License,
Version 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The JA4 method is by
FoxIO, under the
[BSD 3-Clause licence](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4).

The code was written with the assistance of Claude Fable (Anthropic).
