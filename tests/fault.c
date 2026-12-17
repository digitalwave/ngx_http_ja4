/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Test only: linked into the fault module with --wrap. The environment variable
 * JA4_FAULT names the call that fails: digest, index, exdata, conn, ja4 or raw.
 * The last three are pool allocations, which fail in worker processes only.
 */
#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/err.h>

#include "../ja4_parser.h"

int __real_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n);
int __wrap_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n);
int __real_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
    CRYPTO_EX_new *n, CRYPTO_EX_dup *d, CRYPTO_EX_free *f);
int __wrap_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
    CRYPTO_EX_new *n, CRYPTO_EX_dup *d, CRYPTO_EX_free *f);
int __real_SSL_set_ex_data(SSL *ssl, int idx, void *data);
int __wrap_SSL_set_ex_data(SSL *ssl, int idx, void *data);
void *__real_ngx_pcalloc(ngx_pool_t *pool, size_t size);
void *__wrap_ngx_pcalloc(ngx_pool_t *pool, size_t size);
void *__real_ngx_pnalloc(ngx_pool_t *pool, size_t size);
void *__wrap_ngx_pnalloc(ngx_pool_t *pool, size_t size);

static int
fails(const char *what)
{
    const char  *v = getenv("JA4_FAULT");

    return v && !strcmp(v, what);
}

/* Like a real failure. If it stays in OpenSSL's error queue, nginx logs an
 * alert, and the test fails. */
static int
fails_with_error(const char *what)
{
    if (!fails(what)) {
        return 0;
    }
    ERR_raise(ERR_LIB_SSL, ERR_R_INTERNAL_ERROR);
    return 1;
}

int
__wrap_EVP_DigestFinal_ex(EVP_MD_CTX *c, unsigned char *md, unsigned *n)
{
    return fails_with_error("digest") ? 0 : __real_EVP_DigestFinal_ex(c, md, n);
}

int
__wrap_CRYPTO_get_ex_new_index(int class_index, long argl, void *argp,
    CRYPTO_EX_new *n, CRYPTO_EX_dup *d, CRYPTO_EX_free *f)
{
    return fails("index") ? -1 : __real_CRYPTO_get_ex_new_index(class_index,
                                                       argl, argp, n, d, f);
}

int
__wrap_SSL_set_ex_data(SSL *ssl, int idx, void *data)
{
    return fails_with_error("exdata") ? 0 : __real_SSL_set_ex_data(ssl, idx, data);
}

void *
__wrap_ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    return ngx_process == NGX_PROCESS_WORKER && fails("conn")
           ? NULL : __real_ngx_pcalloc(pool, size);
}

void *
__wrap_ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    return ngx_process == NGX_PROCESS_WORKER
           && fails(size == JA4_LEN ? "ja4" : "raw")
           ? NULL : __real_ngx_pnalloc(pool, size);
}
