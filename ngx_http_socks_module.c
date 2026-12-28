
/*
 * SOCKS5 (RFC 1928, RFC 1929) for proxy_pass and grpc_pass.
 *
 * The core calls ngx_http_upstream_tunnel_t hooks: init() before connect()
 * redirects the connection to the SOCKS server, start() runs the handshake
 * on the connected socket, before TLS and the HTTP request.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_http_proxy_module.h"


#define NGX_HTTP_SOCKS_BUF  520


#if (NGX_HTTP_V2)
extern ngx_module_t  ngx_http_grpc_module;
#endif


typedef struct {
    ngx_addr_t                  *addr;
    ngx_str_t                    username;
    ngx_str_t                    password;
} ngx_http_socks_loc_conf_t;


typedef struct {
    ngx_event_get_peer_pt        get;
    ngx_event_free_peer_pt       free;
    ngx_event_notify_peer_pt     notify;
#if (NGX_HTTP_SSL)
    ngx_event_set_peer_session_pt   set_session;
    ngx_event_save_peer_session_pt  save_session;
#endif
    void                        *data;

    ngx_addr_t                  *proxy;
    struct sockaddr             *target;
    socklen_t                    target_len;

    enum {
        socks_method = 0,
        socks_auth,
        socks_reply_head,
        socks_reply_tail
    } state;

    ngx_atomic_uint_t            connection;

    u_char                       out[NGX_HTTP_SOCKS_BUF];
    size_t                       out_len;
    size_t                       out_pos;
    u_char                       in[NGX_HTTP_SOCKS_BUF];
    size_t                       in_len;
    size_t                       need;
} ngx_http_socks_ctx_t;


static ngx_int_t ngx_http_socks_init(ngx_http_request_t *r,
    ngx_http_upstream_t *u);
static void ngx_http_socks_start(ngx_http_request_t *r,
    ngx_http_upstream_t *u);
static void ngx_http_socks_run(ngx_http_request_t *r, ngx_http_upstream_t *u);
static ngx_int_t ngx_http_socks_step(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_http_socks_ctx_t *ctx);
static ngx_int_t ngx_http_socks_connect_request(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_http_socks_ctx_t *ctx);
static ngx_int_t ngx_http_socks_get_peer(ngx_peer_connection_t *pc,
    void *data);
static void ngx_http_socks_free_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state);
static void ngx_http_socks_notify_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t type);
#if (NGX_HTTP_SSL)
static ngx_int_t ngx_http_socks_set_session(ngx_peer_connection_t *pc,
    void *data);
static void ngx_http_socks_save_session(ngx_peer_connection_t *pc,
    void *data);
#endif

static void *ngx_http_socks_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_socks_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static char *ngx_http_socks_pass(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);


static ngx_http_upstream_tunnel_t  ngx_http_socks_tunnel = {
    ngx_http_socks_init,
    ngx_http_socks_start
};


static ngx_command_t  ngx_http_socks_commands[] = {

    { ngx_string("socks_pass"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LIF_CONF
                        |NGX_CONF_TAKE1,
      ngx_http_socks_pass,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("socks_username"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LIF_CONF
                        |NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_socks_loc_conf_t, username),
      NULL },

    { ngx_string("socks_password"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LIF_CONF
                        |NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_socks_loc_conf_t, password),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_socks_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */
    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */
    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */
    ngx_http_socks_create_loc_conf,        /* create location configuration */
    ngx_http_socks_merge_loc_conf          /* merge location configuration */
};


ngx_module_t  ngx_http_socks_module = {
    NGX_MODULE_V1,
    &ngx_http_socks_module_ctx,            /* module context */
    ngx_http_socks_commands,               /* module directives */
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


static ngx_int_t
ngx_http_socks_init(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ngx_http_socks_ctx_t       *ctx;
    ngx_http_socks_loc_conf_t  *slcf;

    if (u->peer.get == ngx_http_socks_get_peer) {
        return NGX_OK;
    }

    slcf = ngx_http_get_module_loc_conf(r, ngx_http_socks_module);

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_socks_ctx_t));
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_http_set_ctx(r, ctx, ngx_http_socks_module);

    ctx->proxy = slcf->addr;
    ctx->data = u->peer.data;
    ctx->get = u->peer.get;
    ctx->free = u->peer.free;
    ctx->notify = u->peer.notify;

    u->peer.data = ctx;
    u->peer.get = ngx_http_socks_get_peer;
    u->peer.free = ngx_http_socks_free_peer;

    if (ctx->notify) {
        u->peer.notify = ngx_http_socks_notify_peer;
    }

#if (NGX_HTTP_SSL)
    ctx->set_session = u->peer.set_session;
    ctx->save_session = u->peer.save_session;

    if (ctx->set_session) {
        u->peer.set_session = ngx_http_socks_set_session;
    }

    if (ctx->save_session) {
        u->peer.save_session = ngx_http_socks_save_session;
    }
#endif

    return NGX_OK;
}


static ngx_int_t
ngx_http_socks_get_peer(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_socks_ctx_t  *ctx = data;

    ngx_int_t  rc;

    ctx->target = NULL;
    pc->cached = 0;

    rc = ctx->get(pc, ctx->data);

    if (rc != NGX_OK) {
        /* NGX_DONE: a cached connection, its tunnel is already set up */
        return rc;
    }

    /* the balancer chose the target, but connect to the SOCKS server */

    ctx->target = pc->sockaddr;
    ctx->target_len = pc->socklen;

    pc->sockaddr = ctx->proxy->sockaddr;
    pc->socklen = ctx->proxy->socklen;

    return NGX_OK;
}


static void
ngx_http_socks_free_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state)
{
    ngx_http_socks_ctx_t  *ctx = data;

    if (ctx->target) {
        /* keepalive caches connections by the target address */
        pc->sockaddr = ctx->target;
        pc->socklen = ctx->target_len;
    }

    ctx->free(pc, ctx->data, state);
}


static void
ngx_http_socks_notify_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t type)
{
    ngx_http_socks_ctx_t  *ctx = data;

    ctx->notify(pc, ctx->data, type);
}


#if (NGX_HTTP_SSL)

static ngx_int_t
ngx_http_socks_set_session(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_socks_ctx_t  *ctx = data;

    return ctx->set_session(pc, ctx->data);
}


static void
ngx_http_socks_save_session(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_socks_ctx_t  *ctx = data;

    ctx->save_session(pc, ctx->data);
}

#endif


static void
ngx_http_socks_start(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    u_char                     *p;
    ngx_connection_t           *c;
    ngx_http_socks_ctx_t       *ctx;
    ngx_http_socks_loc_conf_t  *slcf;

    c = u->peer.connection;
    ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    slcf = ngx_http_get_module_loc_conf(r, ngx_http_socks_module);

    if (ctx == NULL) {
        ngx_http_upstream_tunnel_error(r, u, NGX_HTTP_UPSTREAM_FT_ERROR);
        return;
    }

    if (ctx->connection != c->number) {

        /* a new connection, including a retry on the next peer */

        ctx->connection = c->number;
        ctx->state = socks_method;

        p = ctx->out;
        *p++ = 0x05;

        if (slcf->username.len) {
            *p++ = 2;
            *p++ = 0x00;
            *p++ = 0x02;

        } else {
            *p++ = 1;
            *p++ = 0x00;
        }

        ctx->out_len = p - ctx->out;
        ctx->out_pos = 0;
        ctx->in_len = 0;
        ctx->need = 2;

        u->write_event_handler = ngx_http_socks_run;
        u->read_event_handler = ngx_http_socks_run;

        if (c->write->timer_set) {
            ngx_del_timer(c->write);
        }

        ngx_add_timer(c->read, u->conf->connect_timeout);
    }

    ngx_http_socks_run(r, u);
}


static void
ngx_http_socks_run(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ssize_t                n;
    ngx_int_t              rc;
    ngx_connection_t      *c;
    ngx_http_socks_ctx_t  *ctx;

    c = u->peer.connection;
    ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);

    r->connection->log->action = "connecting through SOCKS proxy";

    if (c->read->timedout || c->write->timedout) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, NGX_ETIMEDOUT,
                      "SOCKS handshake timed out");
        ngx_http_upstream_tunnel_error(r, u, NGX_HTTP_UPSTREAM_FT_TIMEOUT);
        return;
    }

    for ( ;; ) {

        if (ctx->out_pos < ctx->out_len) {
            n = c->send(c, ctx->out + ctx->out_pos,
                        ctx->out_len - ctx->out_pos);

            if (n == NGX_AGAIN) {
                break;
            }

            if (n == NGX_ERROR) {
                goto failed;
            }

            ctx->out_pos += n;
            continue;
        }

        if (ctx->in_len < ctx->need) {
            n = c->recv(c, ctx->in + ctx->in_len, ctx->need - ctx->in_len);

            if (n == NGX_AGAIN) {
                break;
            }

            if (n == NGX_ERROR || n == 0) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "SOCKS proxy closed the connection");
                goto failed;
            }

            ctx->in_len += n;
            continue;
        }

        rc = ngx_http_socks_step(r, u, ctx);

        if (rc == NGX_ERROR) {
            goto failed;
        }

        if (rc == NGX_DONE) {
            if (c->read->timer_set) {
                ngx_del_timer(c->read);
            }

            ngx_http_upstream_tunnel_done(r, u);
            return;
        }
    }

    if (ngx_handle_write_event(c->write, 0) != NGX_OK
        || ngx_handle_read_event(c->read, 0) != NGX_OK)
    {
        goto failed;
    }

    return;

failed:

    ngx_http_upstream_tunnel_error(r, u, NGX_HTTP_UPSTREAM_FT_ERROR);
}


/* a complete message is in ctx->in: prepare the next one */

static ngx_int_t
ngx_http_socks_step(ngx_http_request_t *r, ngx_http_upstream_t *u,
    ngx_http_socks_ctx_t *ctx)
{
    u_char                     *p;
    ngx_http_socks_loc_conf_t  *slcf;

    slcf = ngx_http_get_module_loc_conf(r, ngx_http_socks_module);

    switch (ctx->state) {

    case socks_method:

        if (ctx->in[0] != 0x05) {
            break;
        }

        if (ctx->in[1] == 0x00) {
            return ngx_http_socks_connect_request(r, u, ctx);
        }

        if (ctx->in[1] != 0x02 || slcf->username.len == 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "SOCKS proxy: no acceptable auth method");
            return NGX_ERROR;
        }

        p = ctx->out;
        *p++ = 0x01;
        *p++ = (u_char) slcf->username.len;
        p = ngx_cpymem(p, slcf->username.data, slcf->username.len);
        *p++ = (u_char) slcf->password.len;
        p = ngx_cpymem(p, slcf->password.data, slcf->password.len);

        ctx->out_len = p - ctx->out;
        ctx->out_pos = 0;
        ctx->in_len = 0;
        ctx->need = 2;
        ctx->state = socks_auth;

        return NGX_OK;

    case socks_auth:

        if (ctx->in[1] != 0x00) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "SOCKS username/password authentication failed");
            return NGX_ERROR;
        }

        return ngx_http_socks_connect_request(r, u, ctx);

    case socks_reply_head:

        if (ctx->in[0] != 0x05) {
            break;
        }

        if (ctx->in[1] != 0x00) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "SOCKS connect failed, reply code %ui",
                          (ngx_uint_t) ctx->in[1]);
            return NGX_ERROR;
        }

        switch (ctx->in[3]) {
        case 0x01:
            ctx->need = 4 + 4 + 2;
            break;

        case 0x04:
            ctx->need = 4 + 16 + 2;
            break;

        case 0x03:
            ctx->need = 4 + 1 + ctx->in[4] + 2;
            break;

        default:
            goto invalid;
        }

        ctx->state = socks_reply_tail;

        return NGX_OK;

    case socks_reply_tail:

        return NGX_DONE;
    }

invalid:

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "invalid SOCKS proxy response");

    return NGX_ERROR;
}


static ngx_int_t
ngx_http_socks_connect_request(ngx_http_request_t *r, ngx_http_upstream_t *u,
    ngx_http_socks_ctx_t *ctx)
{
    u_char                        *p, text[NGX_SOCKADDR_STRLEN];
    in_port_t                      port;
    in_addr_t                      inaddr;
    ngx_str_t                      host;
    ngx_http_upstream_srv_conf_t  *uscf;
#if (NGX_HAVE_INET6)
    u_char                         addr6[16];
#endif

    uscf = u->upstream;

    if (uscf && (uscf->flags & NGX_HTTP_UPSTREAM_CREATE)) {

        /* an upstream{} block: send the address of the chosen server */

        if (ctx->target == NULL || ctx->target->sa_family == AF_UNIX) {
            return NGX_ERROR;
        }

        port = ngx_inet_get_port(ctx->target);

        host.data = text;
        host.len = ngx_sock_ntop(ctx->target, ctx->target_len, text,
                                 NGX_SOCKADDR_STRLEN, 0);

    } else if (u->resolved) {
        host = u->resolved->host;
        port = u->resolved->port;

    } else if (uscf) {
        /* proxy_pass with a host name: let the SOCKS server resolve it */
        host = uscf->host;
        port = uscf->port;

    } else {
        return NGX_ERROR;
    }

    if (port == 0) {
        port = 80;
#if (NGX_HTTP_SSL)
        if (u->ssl) {
            port = 443;
        }
#endif
    }

    if (host.len == 0 || host.len > 255) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "SOCKS: invalid target host");
        return NGX_ERROR;
    }

    p = ctx->out;
    *p++ = 0x05;
    *p++ = 0x01;                                   /* CONNECT */
    *p++ = 0x00;

#if (NGX_HAVE_INET6)
    if (host.data[0] == '[' && host.len > 2) {
        host.data++;
        host.len -= 2;
    }

    if (ngx_inet6_addr(host.data, host.len, addr6) == NGX_OK) {
        *p++ = 0x04;
        p = ngx_cpymem(p, addr6, 16);
        goto done;
    }
#endif

    inaddr = ngx_inet_addr(host.data, host.len);

    if (inaddr != INADDR_NONE) {
        *p++ = 0x01;
        p = ngx_cpymem(p, &inaddr, 4);

    } else {
        *p++ = 0x03;
        *p++ = (u_char) host.len;
        p = ngx_cpymem(p, host.data, host.len);
    }

#if (NGX_HAVE_INET6)
done:
#endif

    *p++ = (u_char) (port >> 8);
    *p++ = (u_char) port;

    ctx->out_len = p - ctx->out;
    ctx->out_pos = 0;
    ctx->in_len = 0;
    ctx->need = 5;
    ctx->state = socks_reply_head;

    return NGX_OK;
}


static void *
ngx_http_socks_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_socks_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_socks_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->addr = NGX_CONF_UNSET_PTR;

    return conf;
}


static char *
ngx_http_socks_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_socks_loc_conf_t  *prev = parent;
    ngx_http_socks_loc_conf_t  *conf = child;

    ngx_http_proxy_loc_conf_t  *plcf;

    ngx_conf_merge_ptr_value(conf->addr, prev->addr, NULL);
    ngx_conf_merge_str_value(conf->username, prev->username, "");
    ngx_conf_merge_str_value(conf->password, prev->password, "");

    if (conf->username.len > 255 || conf->password.len > 255) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "SOCKS username or password is too long");
        return NGX_CONF_ERROR;
    }

    if (conf->addr) {
        plcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_proxy_module);
        plcf->upstream.tunnel = &ngx_http_socks_tunnel;

#if (NGX_HTTP_V2)
        {
        /* the grpc location configuration is private, "upstream" is first */
        ngx_http_upstream_conf_t  *gucf;

        gucf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_grpc_module);
        gucf->tunnel = &ngx_http_socks_tunnel;
        }
#endif
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_socks_pass(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_socks_loc_conf_t  *slcf = conf;

    u_char     *p, *at, *last;
    ngx_str_t  *value, s;
    ngx_url_t   url;

    if (slcf->addr != NGX_CONF_UNSET_PTR) {
        return "is duplicate";
    }

    value = cf->args->elts;
    s = value[1];

    if (ngx_strcmp(s.data, "off") == 0) {
        slcf->addr = NULL;
        return NGX_CONF_OK;
    }

    if (s.len > 9 && ngx_strncasecmp(s.data, (u_char *) "socks5://", 9) == 0) {
        s.data += 9;
        s.len -= 9;
    }

    /* [user[:password]@]host[:port] */

    at = NULL;
    last = s.data + s.len;

    for (p = s.data; p < last; p++) {
        if (*p == '@') {
            at = p;
        }
    }

    if (at) {
        p = ngx_strlchr(s.data, at, ':');

        slcf->username.data = s.data;
        slcf->username.len = (p ? p : at) - s.data;

        if (p) {
            slcf->password.data = p + 1;
            slcf->password.len = at - p - 1;
        }

        s.data = at + 1;
        s.len = last - s.data;
    }

    ngx_memzero(&url, sizeof(ngx_url_t));

    url.url = s;
    url.default_port = 1080;

    if (ngx_parse_url(cf->pool, &url) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%s in SOCKS server \"%V\"",
                           url.err ? url.err : "invalid address", &url.url);
        return NGX_CONF_ERROR;
    }

    if (url.naddrs == 0) {
        return "has no address";
    }

    slcf->addr = &url.addrs[0];

    return NGX_CONF_OK;
}
