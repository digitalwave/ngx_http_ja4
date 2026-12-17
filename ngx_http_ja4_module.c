/*
 * Copyright 2026 Digitalwave Hungary Ltd.
 * Author: Ervin Hegedus <airween@digitalwave.hu>
 * SPDX-License-Identifier: Apache-2.0
 *
 * ngx_http_ja4_module: the JA4 fingerprint of TLS clients, as variables.
 *
 * The fingerprint is computed once per connection, in OpenSSL's message
 * callback. Whether a request sees it is up to the server block that handles
 * the request. See docs/DESIGN.md.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "ja4_parser.h"

#if !(NGX_HTTP_SSL)
#error "ngx_http_ja4_module needs nginx with --with-http_ssl_module"
#endif

/* LibreSSL, BoringSSL and AWS-LC report lower numbers. */
#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "ngx_http_ja4_module needs OpenSSL 3.0 or later"
#endif

#define NGX_HTTP_JA4_MAX_HELLO  16384
#define NGX_HTTP_JA4_MAX_RAW    4096

/* The streams of a QUIC connection have the type SOCK_STREAM, too. */
#if (nginx_version >= 1025000 && (NGX_QUIC || NGX_COMPAT))
#define ngx_http_ja4_is_quic(c)  ((c)->type != SOCK_STREAM || (c)->quic)
#else
#define ngx_http_ja4_is_quic(c)  ((c)->type != SOCK_STREAM)
#endif


typedef struct {
    ngx_flag_t   enable;
} ngx_http_ja4_srv_conf_t;


/* In the pool of the connection; constant after the ClientHello. */
typedef struct {
    ngx_str_t    status;
    ngx_str_t    ja4;
    ngx_str_t    raw;
} ngx_http_ja4_conn_t;


static void ngx_http_ja4_msg_callback(int write_p, int version,
    int content_type, const void *buf, size_t len, SSL *ssl, void *arg);
static void ngx_http_ja4_process_hello(ngx_connection_t *c,
    ngx_http_ja4_conn_t *jc, const u_char *msg, size_t len);
static ngx_int_t ngx_http_ja4_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_ja4_status_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_ja4_add_variables(ngx_conf_t *cf);
static void *ngx_http_ja4_create_srv_conf(ngx_conf_t *cf);
static char *ngx_http_ja4_merge_srv_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_ja4_init(ngx_conf_t *cf);


/* Allocated by the first configuration that needs it, and kept on reload. */
static int  ngx_http_ja4_index = -1;


static ngx_command_t  ngx_http_ja4_commands[] = {

    { ngx_string("ja4"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_ja4_srv_conf_t, enable),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_ja4_module_ctx = {
    ngx_http_ja4_add_variables,            /* preconfiguration */
    ngx_http_ja4_init,                     /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_http_ja4_create_srv_conf,          /* create server configuration */
    ngx_http_ja4_merge_srv_conf,           /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_ja4_module = {
    NGX_MODULE_V1,
    &ngx_http_ja4_module_ctx,              /* module context */
    ngx_http_ja4_commands,                 /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_variable_t  ngx_http_ja4_vars[] = {

    { ngx_string("ja4"), NULL, ngx_http_ja4_variable,
      offsetof(ngx_http_ja4_conn_t, ja4), 0, 0 },

    { ngx_string("ja4_raw"), NULL, ngx_http_ja4_variable,
      offsetof(ngx_http_ja4_conn_t, raw), 0, 0 },

    { ngx_string("ja4_status"), NULL, ngx_http_ja4_status_variable,
      0, 0, 0 },

      ngx_http_null_variable
};


static ngx_str_t  ngx_http_ja4_missing = ngx_string("missing");


static void
ngx_http_ja4_msg_callback(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    const u_char         *msg = buf;
    ngx_connection_t     *c;
    ngx_http_ja4_conn_t  *jc;

    if (write_p
        || content_type != SSL3_RT_HANDSHAKE
        || len == 0
        || msg[0] != SSL3_MT_CLIENT_HELLO)
    {
        return;
    }

    c = ngx_ssl_get_connection(ssl);

    if (c == NULL || ngx_http_ja4_is_quic(c)) {
        return;
    }

    /* the second ClientHello after a HelloRetryRequest */

    if (SSL_get_ex_data(ssl, ngx_http_ja4_index) != NULL) {
        return;
    }

    jc = ngx_pcalloc(c->pool, sizeof(ngx_http_ja4_conn_t));
    if (jc == NULL) {
        return;
    }

    /* a failure in here must not show up in nginx's own error handling */

    ERR_set_mark();

    if (SSL_set_ex_data(ssl, ngx_http_ja4_index, jc) == 1) {
        ngx_http_ja4_process_hello(c, jc, msg, len);

    } else {
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "ja4: SSL_set_ex_data() failed");
    }

    ERR_pop_to_mark();
}


static void
ngx_http_ja4_process_hello(ngx_connection_t *c, ngx_http_ja4_conn_t *jc,
    const u_char *msg, size_t len)
{
    ja4_rc_t      rc;
    ja4_result_t  res;

    if (len > NGX_HTTP_JA4_MAX_HELLO) {
        ngx_str_set(&jc->status, "oversize");
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "ja4: ClientHello of %uz bytes is too large", len);
        return;
    }

    ngx_str_set(&jc->status, "error");

    rc = ja4_parse(msg, len, 1, NGX_HTTP_JA4_MAX_RAW, &res);

    if (rc != JA4_RC_OK) {
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "ja4: no fingerprint: %s", ja4_rc_str(rc));
        return;
    }

    jc->ja4.data = ngx_pnalloc(c->pool, JA4_LEN);

    if (jc->ja4.data != NULL) {
        ngx_memcpy(jc->ja4.data, res.ja4, JA4_LEN);
        jc->ja4.len = JA4_LEN;
        ngx_str_set(&jc->status, "ok");

        if (res.raw != NULL) {
            jc->raw.data = ngx_pnalloc(c->pool, res.raw_len);

            if (jc->raw.data != NULL) {
                ngx_memcpy(jc->raw.data, res.raw, res.raw_len);
                jc->raw.len = res.raw_len;
            }
        }
    }

    ja4_result_clear(&res);

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "ja4: %V \"%V\"", &jc->status, &jc->ja4);
}


/* Does the server block of this request export anything for it? */

static ngx_uint_t
ngx_http_ja4_enabled(ngx_http_request_t *r)
{
    ngx_http_ja4_srv_conf_t  *jscf;

    jscf = ngx_http_get_module_srv_conf(r, ngx_http_ja4_module);

    return jscf->enable
           && r->connection->ssl != NULL
           && !ngx_http_ja4_is_quic(r->connection);
}


static ngx_int_t
ngx_http_ja4_set_value(ngx_http_variable_value_t *v, ngx_str_t *value)
{
    if (value == NULL || value->len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->len = value->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    v->data = value->data;

    return NGX_OK;
}


static ngx_int_t
ngx_http_ja4_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_http_ja4_conn_t  *jc = NULL;

    if (ngx_http_ja4_enabled(r)) {
        jc = SSL_get_ex_data(r->connection->ssl->connection,
                             ngx_http_ja4_index);
    }

    return ngx_http_ja4_set_value(v,
                         jc ? (ngx_str_t *) ((u_char *) jc + data) : NULL);
}


static ngx_int_t
ngx_http_ja4_status_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_ja4_conn_t  *jc;

    if (!ngx_http_ja4_enabled(r)) {
        return ngx_http_ja4_set_value(v, NULL);
    }

    jc = SSL_get_ex_data(r->connection->ssl->connection, ngx_http_ja4_index);

    return ngx_http_ja4_set_value(v, jc ? &jc->status : &ngx_http_ja4_missing);
}


static ngx_int_t
ngx_http_ja4_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_ja4_vars; v->name.len; v++) {

        /* not changeable: "set $ja4 ..." is a configuration error */

        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static void *
ngx_http_ja4_create_srv_conf(ngx_conf_t *cf)
{
    ngx_http_ja4_srv_conf_t  *jscf;

    jscf = ngx_pcalloc(cf->pool, sizeof(ngx_http_ja4_srv_conf_t));
    if (jscf == NULL) {
        return NULL;
    }

    jscf->enable = NGX_CONF_UNSET;

    return jscf;
}


static char *
ngx_http_ja4_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_ja4_srv_conf_t  *prev = parent;
    ngx_http_ja4_srv_conf_t  *conf = child;

    ngx_conf_merge_value(conf->enable, prev->enable, 0);

    return NGX_CONF_OK;
}


/*
 * The SSL contexts of all servers exist by now: nginx creates them when it
 * merges the server configurations. A new SSL object takes the callback over
 * from its context, and keeps it when SNI selects another server.
 */

static ngx_int_t
ngx_http_ja4_init(ngx_conf_t *cf)
{
    ngx_uint_t                   i, enable;
    ngx_http_ja4_srv_conf_t     *jscf;
    ngx_http_ssl_srv_conf_t     *sscf;
    ngx_http_core_srv_conf_t   **cscfp;
    ngx_http_core_main_conf_t   *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;
    enable = 0;

    for (i = 0; i < cmcf->servers.nelts; i++) {
        jscf = cscfp[i]->ctx->srv_conf[ngx_http_ja4_module.ctx_index];

        if (jscf->enable) {
            enable = 1;
            break;
        }
    }

    if (!enable) {
        return NGX_OK;
    }

    if (ngx_http_ja4_index < 0) {
        ngx_http_ja4_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);

        if (ngx_http_ja4_index < 0) {
            ngx_ssl_error(NGX_LOG_EMERG, cf->log, 0,
                          "ja4: SSL_get_ex_new_index() failed");
            return NGX_ERROR;
        }
    }

    /*
     * All servers, not only those with "ja4 on": the ClientHello arrives
     * before nginx knows which server will handle the requests.
     */

    for (i = 0; i < cmcf->servers.nelts; i++) {
        sscf = cscfp[i]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        if (sscf->ssl.ctx != NULL) {
            SSL_CTX_set_msg_callback(sscf->ssl.ctx, ngx_http_ja4_msg_callback);
        }
    }

    return NGX_OK;
}
