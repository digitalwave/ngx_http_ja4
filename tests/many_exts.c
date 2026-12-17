/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Test only: a TLS client that sends COUNT additional, unknown extensions.
 *
 *   many_exts PORT COUNT
 *
 * Prints the HTTP response. It does not check the certificate.
 */
#include <stdio.h>
#include <stdlib.h>

#include <openssl/bio.h>
#include <openssl/ssl.h>

static int add(SSL *s, unsigned int type, unsigned int context,
               const unsigned char **out, size_t *outlen, X509 *x,
               size_t chainidx, int *al, void *arg)
{
    (void)s; (void)type; (void)context; (void)x; (void)chainidx; (void)al;
    (void)arg;
    *out = NULL;
    *outlen = 0;
    return 1;
}

int main(int argc, char **argv)
{
    static const char req[] = "GET / HTTP/1.1\r\nHost: a.test\r\n"
                              "Connection: close\r\n\r\n";
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    char addr[64], buf[4096];
    BIO *bio;
    int i, n;

    if (argc != 3 || !ctx) {
        return 2;
    }
    /* from 0x2b00, where nothing is assigned and no GREASE value follows soon */
    for (i = 0; i < atoi(argv[2]); i++) {
        if (SSL_CTX_add_custom_ext(ctx, 0x2b00 + (unsigned)i,
                                   SSL_EXT_CLIENT_HELLO, add, NULL, NULL, NULL,
                                   NULL) != 1) {
            fprintf(stderr, "many_exts: extension %d refused\n", i);
            return 1;
        }
    }
    snprintf(addr, sizeof(addr), "127.0.0.1:%s", argv[1]);
    bio = BIO_new_ssl_connect(ctx);
    if (!bio || BIO_set_conn_hostname(bio, addr) != 1
        || BIO_write(bio, req, sizeof(req) - 1) <= 0) {
        fprintf(stderr, "many_exts: cannot connect\n");
        return 1;
    }
    while ((n = BIO_read(bio, buf, sizeof(buf))) > 0) {
        fwrite(buf, 1, (size_t)n, stdout);
    }
    BIO_free_all(bio);
    SSL_CTX_free(ctx);
    return 0;
}
