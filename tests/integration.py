# Copyright 2026 Digitalwave Hungary Ltd.
# Author: Ervin Hegedus <airween@digitalwave.hu>
# SPDX-License-Identifier: Apache-2.0
"""Integration tests: private, unprivileged nginx instances on loopback.

Run through "make integration". Expected fingerprints come from ja4ref.py,
applied to the bytes that a relay saw the client send.
"""
import http.client
import http.server
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ja4ref  # noqa: E402

# not "NGINX": nginx itself uses that variable, to inherit sockets
NGINX = os.environ.get("NGINX_BIN", "/usr/sbin/nginx")
MODULES = os.path.abspath(os.environ["MODULES"])
MODULE = os.path.join(MODULES, "ngx_http_ja4_module.so")
FAULT_MODULE = os.path.join(MODULES, "ngx_http_ja4_module_fault.so")
CLIENTS = os.path.abspath(os.environ["CLIENTS"])
CLIENT = os.path.join(CLIENTS, "tls12_client")
MANY_EXTS = os.path.join(CLIENTS, "many_exts")
# Preloaded into nginx only, for "make integration-asan"
PRELOAD = os.environ.get("NGINX_PRELOAD")
BUILD_INFO = subprocess.run([NGINX, "-V"], capture_output=True,
                            text=True).stderr
VERSION = tuple(int(n) for n in
                re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", BUILD_INFO).groups())
CURL = subprocess.run(["curl", "-V"], capture_output=True, text=True).stdout \
    if shutil.which("curl") else ""

TMP = tempfile.mkdtemp(prefix="ja4test-")
NAMES = ("a.test", "b.test", "off.test", "v.test")


def setUpModule():
    if os.geteuid() == 0:
        raise unittest.SkipTest("must not run as root")
    for name in NAMES:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-keyout", "%s/%s.key" % (TMP, name), "-out",
                        "%s/%s.crt" % (TMP, name), "-subj", "/CN=" + name,
                        "-days", "2"], check=True, capture_output=True)


def tearDownModule():
    if os.environ.get("KEEP"):
        print("logs kept in", TMP)
    else:
        shutil.rmtree(TMP)


_ports = set()


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in _ports:
            _ports.add(port)
            return port


def read(path):
    with open(path, errors="replace") as f:
        return f.read()


DUMP = ('return 200 "server=$server_name\\nstatus=$ja4_status\\nja4=$ja4\\n'
        'raw=$ja4_raw\\nproto=$server_protocol\\nreused=$ssl_session_reused\\n'
        'early=$ssl_early_data\\n";')


def server(port, name, body="", listen="", cert="a.test", tls=True, h2=False):
    """A server block. cert=None: none of its own."""
    old_h2 = h2 and VERSION < (1, 25, 1)
    lines = ["listen 127.0.0.1:%d%s%s %s;" % (port, " ssl" * tls,
                                              " http2" * old_h2, listen),
             "server_name %s;" % name, body]
    if h2 and not old_h2:
        lines.append("http2 on;")
    if cert and tls:
        lines.append("ssl_certificate %s/%s.crt;" % (TMP, cert))
        lines.append("ssl_certificate_key %s/%s.key;" % (TMP, cert))
    if "location / " not in body:
        lines.append("location / { %s }" % DUMP)
    return "server {\n%s\n}\n" % "\n".join(lines)


class Nginx:
    count = 0

    def __init__(self, http, module=MODULE, env=None, start=True):
        Nginx.count += 1
        self.dir = os.path.join(TMP, "nginx%d" % Nginx.count)
        os.mkdir(self.dir)
        self.conf = os.path.join(self.dir, "nginx.conf")
        self.access = os.path.join(self.dir, "access.log")
        self.errors = os.path.join(self.dir, "error.log")
        self.module = os.path.join(self.dir, "module.so")
        shutil.copy(module, self.module)
        self.env = dict(os.environ, **(env or {}))
        if PRELOAD:
            self.env.update(LD_PRELOAD=PRELOAD, ASAN_OPTIONS="detect_leaks=0")
        self.write(http)
        if start:
            self.start()

    def write(self, http, module=True):
        temp = "".join("%s_temp_path %s/%s;\n" % (t, self.dir, t) for t in
                       ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
        with open(self.conf, "w") as f:
            f.write("load_module %s;\n" % self.module if module else "")
            f.write("worker_processes 1;\npid %s/pid;\nerror_log %s info;\n"
                    "env JA4_FAULT;\nenv ASAN_OPTIONS;\n"
                    "events { worker_connections 512; }\nhttp {\n%s"
                    % (self.dir, self.errors, temp))
            if module:
                f.write("log_format j '$status|$server_name|$ja4_status|$ja4';\n"
                        "access_log %s j;\n" % self.access)
            else:
                f.write("access_log off;\n")
            f.write("ssl_protocols TLSv1.2 TLSv1.3;\n%s}\n" % http)

    def test(self):
        """nginx -t: (accepted, messages)"""
        r = subprocess.run([NGINX, "-t", "-c", self.conf, "-e", self.errors],
                           capture_output=True, text=True, env=self.env)
        return r.returncode == 0, r.stderr

    def workers(self):
        r = subprocess.run(["ps", "-o", "pid=", "--ppid", str(self.proc.pid)],
                           capture_output=True, text=True)
        return set(r.stdout.split())

    def start(self):
        ok, messages = self.test()
        if not ok:
            raise RuntimeError(messages)
        self.out = open(os.path.join(self.dir, "out"), "w")
        self.proc = subprocess.Popen(
            [NGINX, "-c", self.conf, "-e", self.errors, "-g", "daemon off;"],
            stdout=self.out, stderr=self.out, env=self.env)
        self.wait(self.workers)
        time.sleep(0.3)

    def reload(self):
        """Returns when all workers of the old configuration are gone."""
        old = self.workers()
        self.proc.send_signal(signal.SIGHUP)
        self.wait(lambda: self.workers() and not self.workers() & old)
        time.sleep(0.3)

    @staticmethod
    def wait(cond):
        end = time.time() + 20
        while not cond():
            if time.time() > end:
                raise RuntimeError("timeout")
            time.sleep(0.05)

    def log(self, count=1):
        """The last lines of the access log, as lists of fields."""
        time.sleep(0.2)
        return [line.split("|") for line in
                read(self.access).splitlines()[-count:]]

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(20)
        self.out.close()
        text = read(self.errors) + read(os.path.join(self.dir, "out"))
        bad = re.findall(r".*(?:\[alert\]|\[crit\]|\[emerg\]|exited on signal|"
                         r"Sanitizer|runtime error).*", text)
        if bad:
            raise AssertionError("\n".join(bad[:10]))


class Relay:
    """Forwards connections to a port, records what the client sends, and can
    cut the first TLS record into records of the given payload size."""

    def __init__(self, port, split=0):
        self.dest, self.split = port, split
        self.conns = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            server = socket.create_connection(("127.0.0.1", self.dest))
            sent = bytearray()
            self.conns.append(sent)
            threading.Thread(target=self._up, args=(client, server, sent),
                             daemon=True).start()
            threading.Thread(target=self._pump, args=(server, client, None),
                             daemon=True).start()

    def _up(self, client, server, sent):
        if self.split:
            head = client.recv(5, socket.MSG_WAITALL)
            body = client.recv(head[3] << 8 | head[4], socket.MSG_WAITALL)
            sent += head + body
            for i in range(0, len(body), self.split):
                part = body[i:i + self.split]
                server.sendall(head[:3] + len(part).to_bytes(2, "big") + part)
                time.sleep(0.002)
        self._pump(client, server, sent)

    @staticmethod
    def _pump(src, dst, record):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if record is not None:
                    record += data
                dst.sendall(data)
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def hellos(self, conn=0):
        """Plaintext ClientHello messages of one connection. Early data may be
        between two of them."""
        data, msgs, out = bytes(self.conns[conn]), b"", []
        while len(data) >= 5:
            n = data[3] << 8 | data[4]
            if data[0] == 22:
                msgs += data[5:5 + n]
            data = data[5 + n:]
        while len(msgs) >= 4 and msgs[0] == 1:
            n = int.from_bytes(msgs[1:4], "big")
            out.append(msgs[:4 + n])
            msgs = msgs[4 + n:]
        return out

    def close(self):
        self.sock.close()


def client_context(version=None, alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if version:
        ctx.minimum_version = ctx.maximum_version = version
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


TLS12, TLS13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3


def connect(port, sni="a.test", ctx=None, session=None):
    ctx = ctx or client_context()
    s = socket.create_connection(("127.0.0.1", port), 10)
    return ctx.wrap_socket(s, server_hostname=sni, session=session)


def talk(s, data):
    """Send raw bytes, return (status, body) of one response."""
    s.sendall(data.encode("latin-1") if isinstance(data, str) else data)
    r = http.client.HTTPResponse(s)
    r.begin()
    return r.status, r.read().decode("latin-1")


def get(host="a.test", path="/", extra=""):
    return "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (path, host, extra)


def parse_dump(body):
    out = {}
    for line in body[max(body.find("server="), 0):].splitlines():
        k, _, v = line.partition("=")
        out[k] = v
    return out


class Base(unittest.TestCase):
    maxDiff = None

    def relay(self, port, split=0):
        r = Relay(port, split)
        self.addCleanup(r.close)
        return r

    def conn(self, *a, **kw):
        s = connect(*a, **kw)
        self.addCleanup(s.close)
        return s

    def nginx(self, *a, **kw):
        n = Nginx(*a, **kw)
        if kw.get("start", True):
            self.addCleanup(n.stop)
        return n

    def one(self, port, sni="a.test", host="a.test", split=0, ctx=None,
            session=None):
        """One request through a relay: (dump, relay, client socket)"""
        relay = self.relay(port, split)
        s = self.conn(relay.port, sni, ctx, session)
        status, body = talk(s, get(host))
        self.assertEqual(status, 200)
        return parse_dump(body), relay, s

    def check_ok(self, d, relay, conn=0):
        fp, raw = ja4ref.ja4(relay.hellos(conn)[0])
        self.assertEqual((d["status"], d["ja4"], d["raw"]), ("ok", fp, raw))

    def check_none(self, d):
        self.assertEqual((d["status"], d["ja4"], d["raw"]), ("", "", ""))


class Main(Base):
    """Most cases share one instance."""

    @classmethod
    def setUpClass(cls):
        p = cls.p = {n: free_port() for n in
                     ("main", "offdef", "reject", "vars", "p384", "legacy",
                      "http", "limit", "proxy", "proxytls", "backend")}
        first = "default_server"
        off = "ja4 off;"
        conf = "ja4 on;\nlimit_req_zone $ja4 zone=z:1m rate=1r/m;\n"
        conf += server(p["main"], "a.test", "ssl_early_data on;", first, h2=True)
        conf += server(p["main"], "b.test", "large_client_header_buffers 2 1k;",
                       cert="b.test", h2=True)
        conf += server(p["main"], "off.test", off, cert="off.test", h2=True)
        conf += server(p["offdef"], "off.test", off, first, cert="off.test")
        conf += server(p["offdef"], "b.test", cert="b.test")
        conf += server(p["reject"], "_", off + "ssl_reject_handshake on;", first,
                       cert=None)
        conf += server(p["reject"], "b.test", cert="b.test")
        conf += server(p["vars"], "v.test",
                       "ssl_certificate %s/$ssl_server_name.crt;\n"
                       "ssl_certificate_key %s/$ssl_server_name.key;"
                       % (TMP, TMP), cert=None)
        conf += server(p["p384"], "a.test", "ssl_ecdh_curve secp384r1;\nssl_early_data on;")
        conf += server(p["legacy"], "a.test", "ssl_protocols TLSv1.2;\n"
                       "ssl_session_cache shared:S:1m;\n"
                       "ssl_ciphers AES128-GCM-SHA256:@SECLEVEL=0;")
        conf += server(p["http"], "a.test", tls=False)
        conf += server(p["limit"], "a.test",
                       "location / { limit_req zone=z; empty_gif; }")
        to = "proxy_pass http://127.0.0.1:%d;" % p["backend"]
        for name, body in (("a.test", ""), ("off.test", off)):
            conf += server(p["proxy"], name, body + "\nproxy_set_header X-JA4 "
                           "$ja4;\nlocation / { %s }" % to)
        conf += server(p["proxytls"], "a.test",
                       'location / { proxy_set_header Host a.test; '
                       'proxy_set_header X-JA4 $ja4; '
                       'add_header X-Front $ja4; '
                       'proxy_pass https://127.0.0.1:%d; }' % p["main"])
        cls.seen = seen = []

        class Backend(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get_all("X-JA4"))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        cls.backend = http.server.ThreadingHTTPServer(
            ("127.0.0.1", p["backend"]), Backend)
        threading.Thread(target=cls.backend.serve_forever, daemon=True).start()
        cls.nginx = Nginx(conf)

    @classmethod
    def tearDownClass(cls):
        cls.backend.shutdown()
        cls.backend.server_close()
        cls.nginx.stop()

    # ---- handshakes

    def test_tls_versions(self):
        for v in (TLS12, TLS13):
            with self.subTest(v):
                d, relay, _ = self.one(self.p["main"], ctx=client_context(v))
                self.check_ok(d, relay)
                self.assertEqual(d["ja4"][1:3],
                                 "12" if v == TLS12 else "13")

    def test_no_sni(self):
        d, relay, _ = self.one(self.p["main"], sni=None)
        self.check_ok(d, relay)
        self.assertEqual(d["ja4"][3], "i")

    def test_split_hello(self):
        for split in (100, 7):
            with self.subTest(split):
                d, relay, _ = self.one(self.p["main"], "b.test", "b.test",
                                       split)
                self.check_ok(d, relay)

    def test_certificate_from_variable(self):
        d, relay, _ = self.one(self.p["vars"], "v.test", "v.test")
        self.check_ok(d, relay)

    def test_resumption(self):
        for v, port in ((TLS12, "legacy"), (TLS13, "main")):
            with self.subTest(v):
                ctx = client_context(v)
                if v == TLS12:
                    ctx.set_ciphers("AES128-GCM-SHA256:@SECLEVEL=0")
                s = self.one(self.p[port], ctx=ctx)[2]
                d, relay, s2 = self.one(self.p[port], ctx=ctx,
                                        session=s.session)
                self.assertTrue(s2.session_reused)
                self.assertEqual(d["reused"], "r")
                self.check_ok(d, relay)

    def s_client(self, port, *args, data=""):
        relay = self.relay(port)
        r = subprocess.run(["openssl", "s_client", "-connect", "127.0.0.1:%d"
                            % relay.port, "-servername", "a.test", "-tls1_3",
                            "-ign_eof"] + list(args), input=data,
                           capture_output=True, text=True, timeout=30)
        return r.stdout, relay

    def test_hello_retry_request(self):
        out, relay = self.s_client(self.p["p384"], "-groups", "X25519:P-384",
                                   data=get(extra="Connection: close\r\n"))
        self.assertEqual(len(relay.hellos()), 2)
        self.check_ok(parse_dump(out), relay)

    def early(self, port, *args, data=""):
        """Resume a session with early data."""
        session = os.path.join(TMP, "session")
        request = os.path.join(TMP, "request")
        req = get(extra="Connection: close\r\n")
        with open(request, "w") as f:
            f.write(req)
        self.s_client(port, "-sess_out", session, *args, data=req)
        return self.s_client(port, "-sess_in", session, "-early_data", request,
                             *args, data=data)

    def test_first_of_two_hellos(self):
        """The second one has no early_data extension, so it differs."""
        out, relay = self.early(self.p["p384"], "-groups", "X25519:P-384",
                                data=get(extra="Connection: close\r\n"))
        fps = [ja4ref.ja4(h)[0] for h in relay.hellos()]
        self.assertEqual(len(set(fps)), 2)
        self.check_ok(parse_dump(out), relay)

    def test_early_data(self):
        out, relay = self.early(self.p["main"])
        d = parse_dump(out)
        self.assertIn("Early data was accepted", out)
        self.assertEqual(d["early"], "1")
        self.check_ok(d, relay)

    def test_no_extensions_and_repeated_ones(self):
        for mode in ("noext", "repeat"):
            with self.subTest(mode):
                r = subprocess.run([CLIENT, str(self.p["legacy"]), mode, "/"],
                                   capture_output=True, text=True, timeout=30)
                hello = re.match(r"hello (\w+)", r.stdout)
                self.assertTrue(hello, r.stderr)
                fp, raw = ja4ref.ja4(bytes.fromhex(hello[1]))
                d = parse_dump(r.stdout)
                self.assertEqual((d["status"], d["ja4"], d["raw"]),
                                 ("ok", fp, raw))

    def test_sslv2_hello(self):
        r = subprocess.run([CLIENT, str(self.p["legacy"]), "v2", "/"],
                           capture_output=True, text=True, timeout=30)
        if "server=" not in r.stdout:
            self.skipTest("OpenSSL refuses SSLv2-format hellos")
        d = parse_dump(r.stdout)
        self.assertEqual((d["status"], d["ja4"], d["raw"]), ("missing", "", ""))

    def test_oversize(self):
        names = [("%03d" % i).ljust(250, "x") for i in range(70)]
        ctx = client_context(alpn=names + ["http/1.1"])
        d, relay, _ = self.one(self.p["main"], ctx=ctx)
        self.assertGreater(len(relay.hellos()[0]), 16384)
        self.assertEqual((d["status"], d["ja4"], d["raw"]),
                         ("oversize", "", ""))

    def test_hello_at_the_limit(self):
        def hello(last):
            ctx = client_context(alpn=[("%03d" % i).ljust(250, "x")
                                       for i in range(50)] +
                                 ["y" * n for n in last] + ["http/1.1"])
            d, relay, _ = self.one(self.p["main"], ctx=ctx)
            return len(relay.hellos()[0]), d, relay

        last = [1] * 16
        missing = 16384 - hello(last)[0]
        self.assertGreater(missing, 0)
        for i in range(len(last)):
            last[i] += min(missing, 250)
            missing -= last[i] - 1
        self.assertEqual(missing, 0)
        length, d, relay = hello(last)
        self.assertEqual(length, 16384)
        self.check_ok(d, relay)
        last[last.index(min(last))] += 1
        length, d, _ = hello(last)
        self.assertEqual((length, d["status"]), (16385, "oversize"))

    def test_raw_limit(self):
        """Each extension adds five characters to the raw form."""
        def run(count):
            relay = self.relay(self.p["main"])
            r = subprocess.run([MANY_EXTS, str(relay.port), str(count)],
                               capture_output=True, text=True, timeout=30)
            fp, raw = ja4ref.ja4(relay.hellos()[0])
            return parse_dump(r.stdout), fp, raw

        fit = (4096 - len(run(0)[2])) // 5
        d, fp, raw = run(fit)
        self.assertGreater(len(raw), 4091)
        self.assertEqual((d["status"], d["ja4"], d["raw"]), ("ok", fp, raw))
        d, fp, raw = run(fit + 1)
        self.assertGreater(len(raw), 4096)
        self.assertEqual((d["status"], d["ja4"], d["raw"]), ("ok", fp, ""))

    def test_broken_hello(self):
        """No request follows, but the reason is logged."""
        count = read(self.nginx.errors).count("ja4: no fingerprint: ")
        for body in (b"\xff" * 12, b"\x03\x03" + b"r" * 32 + b"\x00\x00\x02"):
            msg = b"\x01" + len(body).to_bytes(3, "big") + body
            s = socket.create_connection(("127.0.0.1", self.p["main"]), 10)
            s.sendall(b"\x16\x03\x01" + len(msg).to_bytes(2, "big") + msg)
            while s.recv(100):
                pass
            s.close()
        s = socket.create_connection(("127.0.0.1", self.p["main"]), 10)
        s.sendall(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03abc")
        s.close()
        time.sleep(0.2)
        self.assertEqual(read(self.nginx.errors)
                         .count("ja4: no fingerprint: "), count + 2)
        self.check_ok(*self.one(self.p["main"])[:2])

    # ---- which server decides

    def test_sni_and_host(self):
        on, off = "b.test", "off.test"
        for port, sni, host, want in (
                ("main", on, on, True), ("main", off, off, False),
                ("main", on, off, False), ("main", off, on, True),
                ("offdef", on, on, True), ("offdef", off, off, False),
                ("offdef", None, on, True), ("reject", on, on, True)):
            with self.subTest(port=port, sni=sni, host=host):
                d, relay, _ = self.one(self.p[port], sni, host)
                self.assertEqual(d["server"], host)
                if want:
                    self.check_ok(d, relay)
                else:
                    self.check_none(d)

    def test_keepalive(self):
        relay = self.relay(self.p["main"])
        s = self.conn(relay.port)
        for host in ("a.test", "off.test", "b.test"):
            d = parse_dump(talk(s, get(host))[1])
            self.assertEqual(d["server"], host)
            if host == "off.test":
                self.check_none(d)
            else:
                self.check_ok(d, relay)

    def test_plain_http(self):
        s = socket.create_connection(("127.0.0.1", self.p["http"]), 10)
        self.addCleanup(s.close)
        self.check_none(parse_dump(talk(s, get())[1]))

    def test_plain_http_to_tls_port(self):
        s = socket.create_connection(("127.0.0.1", self.p["main"]), 10)
        self.addCleanup(s.close)
        self.assertEqual(talk(s, get())[0], 400)
        self.assertEqual(self.nginx.log()[0][2:], ["-", "-"])

    # ---- HTTP/2

    @unittest.skipUnless("HTTP2" in CURL, "curl without HTTP/2")
    def test_http2(self):
        relay = self.relay(self.p["main"])
        to = "a.test:%d:127.0.0.1" % relay.port
        url = "https://a.test:%d/" % relay.port
        r = subprocess.run(["curl", "-sk", "--http2", "--parallel", "--resolve",
                            to] + ["%s?%d" % (url, i) for i in range(10)],
                           capture_output=True, text=True, timeout=30)
        fp, _ = ja4ref.ja4(relay.hellos()[0])
        self.assertEqual(len(relay.conns), 1)
        self.assertEqual(r.stdout.count("\nja4=%s\n" % fp), 10)
        self.assertEqual(r.stdout.count("\nproto=HTTP/2.0\n"), 10)
        r = subprocess.run(["curl", "-sk", "--http2", "--resolve", to, "-H",
                            "Host: off.test", url], capture_output=True,
                           text=True, timeout=30)
        self.assertIn("server=off.test\nstatus=\nja4=\n", r.stdout)

    # ---- refused requests

    def test_refused_requests_in_the_log(self):
        big = "X: " + "a" * 9000 + "\r\n"
        for sni, data, server_, ok in (
                ("a.test", "G\x01T / HTTP/1.1\r\n\r\n", "a.test", True),
                ("a.test", "GET / HTTP/1.1\r\n\r\n", "a.test", True),
                ("b.test", get("b.test", extra=big), "b.test", True),
                ("off.test", "G\x01T / HTTP/1.1\r\n\r\n", "off.test", False)):
            with self.subTest(sni=sni, data=data[:20]):
                relay = self.relay(self.p["main"])
                s = self.conn(relay.port, sni)
                s.sendall(data.encode("latin-1"))
                self.assertIn(b" 400 ", s.recv(100))
                s.close()
                fp, _ = ja4ref.ja4(relay.hellos()[0])
                self.assertEqual(self.nginx.log()[0], ["400", server_] +
                                 (["ok", fp] if ok else ["-", "-"]))

    # ---- use in the configuration

    def test_limit_req(self):
        codes = []
        for _ in range(3):
            s = self.conn(self.p["limit"])
            codes.append(talk(s, get())[0])
        self.assertEqual(codes, [200, 503, 503])

    def test_proxy_header(self):
        forged = "X-JA4: forged\r\nx-ja4: again\r\n"
        relay = self.relay(self.p["proxy"])
        talk(self.conn(relay.port), get(extra=forged))
        self.assertEqual(self.seen[-1], [ja4ref.ja4(relay.hellos()[0])[0]])
        talk(self.conn(self.p["proxy"], "off.test"),
             get("off.test", extra=forged))
        self.assertIsNone(self.seen[-1])

    def test_outgoing_tls(self):
        """nginx as a client has a fingerprint of its own."""
        relay = self.relay(self.p["proxytls"])
        s = self.conn(relay.port)
        s.sendall(get().encode())
        r = http.client.HTTPResponse(s)
        r.begin()
        d = parse_dump(r.read().decode())
        fp, _ = ja4ref.ja4(relay.hellos()[0])
        self.assertEqual(r.getheader("X-Front"), fp)
        self.assertEqual(d["status"], "ok")
        self.assertNotEqual(d["ja4"], fp)


class Configuration(Base):
    def test_blocking_without_fingerprint(self):
        """The example of the README."""
        port = free_port()
        self.nginx("map $ja4_status $ja4_unknown { default 1; ok 0; }\n" +
                   server(port, "a.test",
                          "ja4 on;\nif ($ja4_unknown) { return 403; }"))
        self.assertEqual(talk(self.conn(port), get())[0], 200)
        ctx = client_context(alpn=[("%03d" % i).ljust(250, "x")
                                   for i in range(70)] + ["http/1.1"])
        self.assertEqual(talk(self.conn(port, ctx=ctx), get())[0], 403)

    def accepted(self, http, **kw):
        return self.nginx(http, start=False, **kw).test()

    def test_errors(self):
        port = free_port()
        for body in ("ja4 maybe;", "ja4;", "ja4 on; ja4 off;",
                     "ja4 on; set $ja4 x;", "location /x { ja4 on; }"):
            with self.subTest(body):
                self.assertFalse(self.accepted(server(port, "a.test", body))[0])
        self.assertTrue(self.accepted(server(port, "a.test", "ja4 on;"))[0])

    def test_default_is_off(self):
        port = free_port()
        self.nginx(server(port, "a.test"))
        self.check_none(self.one(port)[0])

    def test_map_and_reload(self):
        port = free_port()
        relay = self.relay(port)

        def conf(fp, ja4="on"):
            return ('map $ja4 $listed { default 0; "%s" 1; }\n' % fp +
                    server(port, "a.test", "ja4 %s;\nif ($listed) { return "
                           "403; }" % ja4))

        nginx = self.nginx(conf("none"))
        ctx = client_context()
        s = self.conn(relay.port, ctx=ctx)
        status, body = talk(s, get())
        self.assertEqual(status, 200)
        self.check_ok(parse_dump(body), relay)
        fp = parse_dump(body)["ja4"]
        s.close()

        def status_now():
            return talk(self.conn(port), get())[0]

        nginx.write(conf(fp))
        nginx.reload()
        self.assertEqual(status_now(), 403)
        other = client_context(alpn=["http/1.1"])
        self.assertEqual(talk(self.conn(port, ctx=other), get())[0], 200)
        nginx.write(conf(fp, "off"))
        nginx.reload()
        self.assertEqual(status_now(), 200)
        nginx.write(conf(fp))
        nginx.reload()
        self.assertEqual(status_now(), 403)

    def test_module_removed_and_loaded_again(self):
        port = free_port()
        conf = server(port, "a.test", "ja4 on;")
        nginx = self.nginx(conf)
        for _ in range(2):
            self.check_ok(*self.one(port)[:2])
            nginx.write(server(port, "a.test", 'location / { return 200 x; }'),
                        module=False)
            nginx.reload()
            self.assertEqual(talk(self.conn(port), get())[1], "x")
            nginx.write(conf)
            nginx.reload()
        self.check_ok(*self.one(port)[:2])


@unittest.skipUnless(VERSION >= (1, 25, 0)
                     and "--with-http_v3_module" in BUILD_INFO,
                     "nginx without HTTP/3")
@unittest.skipUnless("HTTP3" in CURL, "curl without HTTP/3")
class Http3(Base):
    def test_http3(self):
        port = free_port()
        self.nginx(server(port, "a.test", "ja4 on;\nlisten 127.0.0.1:%d quic;"
                          % port))
        for _ in range(3):
            r = subprocess.run(["curl", "-sSk", "-m", "10", "--http3-only",
                                "https://127.0.0.1:%d/" % port],
                               capture_output=True, text=True)
            d = parse_dump(r.stdout)
            self.assertEqual(d.get("proto"), "HTTP/3.0", r.stderr)
            self.check_none(d)
        self.check_ok(*self.one(port)[:2])


class Faults(Base):
    def run_with(self, fault):
        port = free_port()
        self.nginx(server(port, "a.test", "ja4 on;"), module=FAULT_MODULE,
                   env={"JA4_FAULT": fault})
        return self.one(port)

    def test_fault_module_without_fault(self):
        self.check_ok(*self.run_with("none")[:2])

    def test_failures(self):
        for fault, status in (("digest", "error"), ("exdata", "missing"),
                              ("conn", "missing"), ("ja4", "error")):
            with self.subTest(fault):
                d, _, _ = self.run_with(fault)
                self.assertEqual((d["status"], d["ja4"], d["raw"]),
                                 (status, "", ""))

    def test_no_memory_for_raw(self):
        d, relay, _ = self.run_with("raw")
        self.assertEqual((d["status"], d["ja4"], d["raw"]),
                         ("ok", ja4ref.ja4(relay.hellos()[0])[0], ""))

    def test_no_index(self):
        for value, want in (("on", False), ("off", True)):
            ok, messages = self.nginx(
                server(free_port(), "a.test", "ja4 %s;" % value),
                module=FAULT_MODULE, env={"JA4_FAULT": "index"},
                start=False).test()
            self.assertEqual(ok, want, messages)


if __name__ == "__main__":
    unittest.main()
