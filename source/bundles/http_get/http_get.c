/* Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/stat.h>

#include "log.h"

typedef struct ssl_data {
  char *ptr;
  size_t size;
} ssl_data_t;

#ifdef __PROSPERO__
int sceNetInit();
int sceNetPoolCreate(const char *, int, int);
int sceNetPoolDestroy(int);
int sceSslInit(size_t);
int sceSslTerm(int);
int sceHttpInit(int, int, size_t);
int sceHttpTerm(int);
int sceHttpsLoadCert(int, int, const ssl_data_t **, const ssl_data_t *,
                     const ssl_data_t *);
int sceHttpsSetSslCallback(int, void *, void *);
int sceHttpSetResponseHeaderMaxSize(int, size_t);
int sceHttpCreateTemplate(int, const char *, int, int);
int sceHttpDeleteTemplate(int);
int sceHttpCreateConnectionWithURL(int, const char *, int);
int sceHttpDeleteConnection(int);
int sceHttpCreateRequestWithURL(int, int, const char *, uint64_t);
int sceHttpDeleteRequest(int);
int sceHttpSetResolveTimeOut(int, uint32_t);
int sceHttpSetConnectTimeOut(int, uint32_t);
int sceHttpSetSendTimeOut(int, uint32_t);
int sceHttpSetRecvTimeOut(int, uint32_t);
int sceHttpSendRequest(int, const void *, size_t);
int sceHttpGetStatusCode(int, int *);
int sceHttpReadData(int, void *, size_t);
#else
int sceSysmoduleLoadModuleInternal(uint32_t);
int sceKernelDlsym(int, const char *, void **);
#endif

#define SCE_HTTP_VERSION_1_1 2
#define SCE_HTTP_METHOD_GET 0

#define HTTP_RESOLVE_TIMEOUT_US (4 * 1000 * 1000)
#define HTTP_CONNECT_TIMEOUT_US (6 * 1000 * 1000)
#define HTTP_SEND_TIMEOUT_US (6 * 1000 * 1000)
#define HTTP_RECV_TIMEOUT_US (8 * 1000 * 1000)
#define HTTP_HEADER_MAX 0x10000
#define EXTRA_ROOTS_MAX (1024 * 1024)

#include "roots.inc"

typedef struct http_api {
  int (*net_init)(void);
  int (*net_pool_create)(const char *, int, int);
  int (*net_pool_destroy)(int);
  int (*ssl_init)(size_t);
  int (*ssl_term)(int);
  int (*http_init)(int, int, size_t);
  int (*http_term)(int);
  int (*load_cert)(int, int, const ssl_data_t **, const ssl_data_t *,
                   const ssl_data_t *);
  int (*set_ssl_callback)(int, void *, void *);
  int (*set_header_max)(int, size_t);
  int (*create_template)(int, const char *, int, int);
  int (*delete_template)(int);
  int (*create_connection)(int, const char *, int);
  int (*delete_connection)(int);
  int (*create_request)(int, int, const char *, uint64_t);
  int (*delete_request)(int);
  int (*set_resolve_timeout)(int, uint32_t);
  int (*set_connect_timeout)(int, uint32_t);
  int (*set_send_timeout)(int, uint32_t);
  int (*set_recv_timeout)(int, uint32_t);
  int (*send_request)(int, const void *, size_t);
  int (*get_status)(int, int *);
  int (*read_data)(int, void *, size_t);
} http_api_t;

static http_api_t api;
static int g_libnetMemId = -1;
static int g_libsslCtxId = -1;
static int g_libhttpCtxId = -1;
static int g_tmplId = -1;
static int g_connId = -1;
static int g_reqId = -1;

static int
http_step(const char *what, int ret) {
  LOG_PRINTF("http_get: %s -> 0x%08x\n", what, ret);
  if(ret < 0) {
    printf("%s failed: 0x%08x\n", what, ret);
  }

  return ret;
}

#ifndef __PROSPERO__
static void *
http_find(const char *name) {
  void *addr = 0;

  for(int handle = 1; handle < 200; handle++) {
    sceKernelDlsym(handle, name, &addr);
    if(addr) {
      return addr;
    }
  }

  return 0;
}
#endif

/* Fills the function table. On PS4 the Net, NetCtl, Ssl and Http libraries
 * must be brought in by the system module loader: linking against their stubs
 * leaves libSceSsl unloaded in this process and every https request fails with
 * an invalid SSL id. The symbols are then looked up in whichever loaded module
 * has them. PS5 links the libraries directly. */
static int
http_load_api(void) {
#ifdef __PROSPERO__
  api.net_init = sceNetInit;
  api.net_pool_create = sceNetPoolCreate;
  api.net_pool_destroy = sceNetPoolDestroy;
  api.ssl_init = sceSslInit;
  api.ssl_term = sceSslTerm;
  api.http_init = sceHttpInit;
  api.http_term = sceHttpTerm;
  api.load_cert = sceHttpsLoadCert;
  api.set_ssl_callback = sceHttpsSetSslCallback;
  api.set_header_max = sceHttpSetResponseHeaderMaxSize;
  api.create_template = sceHttpCreateTemplate;
  api.delete_template = sceHttpDeleteTemplate;
  api.create_connection = sceHttpCreateConnectionWithURL;
  api.delete_connection = sceHttpDeleteConnection;
  api.create_request = sceHttpCreateRequestWithURL;
  api.delete_request = sceHttpDeleteRequest;
  api.set_resolve_timeout = sceHttpSetResolveTimeOut;
  api.set_connect_timeout = sceHttpSetConnectTimeOut;
  api.set_send_timeout = sceHttpSetSendTimeOut;
  api.set_recv_timeout = sceHttpSetRecvTimeOut;
  api.send_request = sceHttpSendRequest;
  api.get_status = sceHttpGetStatusCode;
  api.read_data = sceHttpReadData;

  return 0;
#else
  static const uint32_t modules[] = { 0x8000001c, 0x80000009, 0x8000000b,
                                      0x8000000a };

  for(size_t i = 0; i < sizeof(modules) / sizeof(modules[0]); i++) {
    if(sceSysmoduleLoadModuleInternal(modules[i])) {
      printf("sysmodule 0x%x did not load\n", modules[i]);
    }
  }

#define REQUIRE(field, name)                                                  \
  do {                                                                        \
    *(void **)&api.field = http_find(name);                                   \
    if(!api.field) {                                                          \
      printf("%s is missing\n", name);                                        \
      return -1;                                                              \
    }                                                                         \
  } while(0)

  REQUIRE(net_init, "sceNetInit");
  REQUIRE(net_pool_create, "sceNetPoolCreate");
  REQUIRE(net_pool_destroy, "sceNetPoolDestroy");
  REQUIRE(ssl_init, "sceSslInit");
  REQUIRE(ssl_term, "sceSslTerm");
  REQUIRE(http_init, "sceHttpInit");
  REQUIRE(http_term, "sceHttpTerm");
  REQUIRE(load_cert, "sceHttpsLoadCert");
  REQUIRE(set_ssl_callback, "sceHttpsSetSslCallback");
  REQUIRE(set_header_max, "sceHttpSetResponseHeaderMaxSize");
  REQUIRE(create_template, "sceHttpCreateTemplate");
  REQUIRE(delete_template, "sceHttpDeleteTemplate");
  REQUIRE(create_connection, "sceHttpCreateConnectionWithURL");
  REQUIRE(delete_connection, "sceHttpDeleteConnection");
  REQUIRE(create_request, "sceHttpCreateRequestWithURL");
  REQUIRE(delete_request, "sceHttpDeleteRequest");
  REQUIRE(set_resolve_timeout, "sceHttpSetResolveTimeOut");
  REQUIRE(set_connect_timeout, "sceHttpSetConnectTimeOut");
  REQUIRE(set_send_timeout, "sceHttpSetSendTimeOut");
  REQUIRE(set_recv_timeout, "sceHttpSetRecvTimeOut");
  REQUIRE(send_request, "sceHttpSendRequest");
  REQUIRE(get_status, "sceHttpGetStatusCode");
  REQUIRE(read_data, "sceHttpReadData");
#undef REQUIRE

  return 0;
#endif
}

static int
http_ssl_callback(void) {
  return 0;
}

static char *
http_read_file(const char *path, size_t *size) {
  char *buf;
  FILE *file;
  long len;

  if(!(file = fopen(path, "rb"))) {
    perror(path);
    return NULL;
  }
  if(fseek(file, 0, SEEK_END) || (len = ftell(file)) < 0 || len > EXTRA_ROOTS_MAX
     || fseek(file, 0, SEEK_SET) || !(buf = malloc(len + 1))) {
    fprintf(stderr, "%s: cannot be read as a root certificate bundle\n", path);
    fclose(file);
    return NULL;
  }
  if(fread(buf, 1, len, file) != (size_t)len) {
    perror(path);
    free(buf);
    fclose(file);
    return NULL;
  }
  fclose(file);
  buf[len] = 0;
  *size = len;

  return buf;
}

/* Trusts the bundled roots, plus every certificate in the PEM bundle at
 * extra_path if one is given, so https certificates are really verified. The
 * SSL library takes each root as its own PEM entry; DER is refused as
 * SCE_SSL_ERROR_INVALID_FORMAT, and a bundle in a single entry is not split. */
static int
http_trust_roots(const char *extra_path) {
  static const char begin[] = "-----BEGIN CERTIFICATE-----";
  static const char end[] = "-----END CERTIFICATE-----";
  const size_t builtin = sizeof(ROOT_CERTS) / sizeof(ROOT_CERTS[0]);
  size_t extra_size = 0;
  size_t count = builtin;
  size_t room = builtin;
  const ssl_data_t **list;
  ssl_data_t *data;
  char *extra = NULL;
  int ret = -1;

  if(extra_path) {
    if(!(extra = http_read_file(extra_path, &extra_size))) {
      return -1;
    }
    for(char *p = extra; (p = strstr(p, begin)); p += sizeof(begin) - 1) {
      room++;
    }
  }

  data = calloc(room, sizeof(*data));
  list = calloc(room, sizeof(*list));
  if(data && list) {
    for(size_t i = 0; i < builtin; i++) {
      data[i].ptr = (char *)ROOT_CERTS[i];
      data[i].size = strlen(ROOT_CERTS[i]);
    }

    for(char *p = extra; p && (p = strstr(p, begin)) && count < room;) {
      char *stop = strstr(p, end);

      if(!stop) {
        break;
      }
      stop += sizeof(end) - 1;
      if(*stop == '\r') {
        stop++;
      }
      if(*stop == '\n') {
        stop++;
      }
      data[count].ptr = p;
      data[count].size = stop - p;
      count++;
      p = stop;
    }

    for(size_t i = 0; i < count; i++) {
      list[i] = &data[i];
    }

    ret = http_step("sceHttpsLoadCert",
                    api.load_cert(g_libhttpCtxId, (int)count, list, NULL, NULL));
  }

  free(list);
  free(data);
  free(extra);

  return ret;
}

/* Brings up net, ssl and http contexts in the order the SCE libraries
 * require, each feeding the next. The bundled roots are trusted for every url,
 * since an http url can redirect to https, or with insecure set the
 * certificate check is turned off. http_fini() tears the
 * same ids down in reverse. */
static int
http_init(const char *agent, const char *url, int insecure,
          const char *extra_ca) {
  if(http_load_api()) {
    return -1;
  }

  if(http_step("sceNetInit", api.net_init()) < 0) {
    return -1;
  }

  g_libnetMemId = api.net_pool_create("http_get", 128 * 1024, 0);
  if(http_step("sceNetPoolCreate", g_libnetMemId) < 0) {
    return -1;
  }

  g_libsslCtxId = api.ssl_init(512 * 1024);
  if(http_step("sceSslInit", g_libsslCtxId) < 0) {
    return -1;
  }

  g_libhttpCtxId = api.http_init(g_libnetMemId, g_libsslCtxId, 512 * 1024);
  if(http_step("sceHttpInit", g_libhttpCtxId) < 0) {
    return -1;
  }

  if(!insecure && http_trust_roots(extra_ca) < 0) {
    return -1;
  }

  g_tmplId = api.create_template(g_libhttpCtxId, agent, SCE_HTTP_VERSION_1_1, 1);
  if(http_step("sceHttpCreateTemplate", g_tmplId) < 0) {
    return -1;
  }

  http_step("sceHttpSetResponseHeaderMaxSize",
            api.set_header_max(g_tmplId, HTTP_HEADER_MAX));

  if(insecure
     && http_step("sceHttpsSetSslCallback",
                  api.set_ssl_callback(g_tmplId, http_ssl_callback, 0))
            < 0) {
    return -1;
  }

  g_connId = api.create_connection(g_tmplId, url, 0);
  if(http_step("sceHttpCreateConnectionWithURL", g_connId) < 0) {
    return -1;
  }

  g_reqId = api.create_request(g_connId, SCE_HTTP_METHOD_GET, url, 0);
  if(http_step("sceHttpCreateRequestWithURL", g_reqId) < 0) {
    return -1;
  }

  api.set_resolve_timeout(g_reqId, HTTP_RESOLVE_TIMEOUT_US);
  api.set_connect_timeout(g_reqId, HTTP_CONNECT_TIMEOUT_US);
  api.set_send_timeout(g_reqId, HTTP_SEND_TIMEOUT_US);
  api.set_recv_timeout(g_reqId, HTTP_RECV_TIMEOUT_US);

  return 0;
}

static int
http_get(int outfd) {
  char buf[0x1000];
  int length = -1;
  int status = -1;

  if(http_step("sceHttpSendRequest", api.send_request(g_reqId, NULL, 0)) < 0) {
    return -1;
  }

  if(http_step("sceHttpGetStatusCode", api.get_status(g_reqId, &status)) < 0) {
    return -1;
  }

  if(status == 200) {
    while((length = api.read_data(g_reqId, buf, sizeof(buf) - 1)) > 0) {
      if(write(outfd, buf, length) != length) {
        perror("write");
        return -1;
      }
    }
  } else {
    printf("Status: %d\n", status);
  }

  return status == 200 ? 0 : status;
}

static void
http_fini(void) {
  if(!api.http_term) {
    return;
  }

  if(g_reqId >= 0) {
    api.delete_request(g_reqId);
  }

  if(g_connId >= 0) {
    api.delete_connection(g_connId);
  }

  if(g_tmplId >= 0) {
    api.delete_template(g_tmplId);
  }

  if(g_libhttpCtxId >= 0) {
    api.http_term(g_libhttpCtxId);
  }

  if(g_libsslCtxId >= 0) {
    api.ssl_term(g_libsslCtxId);
  }

  if(g_libnetMemId >= 0) {
    api.net_pool_destroy(g_libnetMemId);
  }
}

static void
http_usage(const char *cmd) {
  printf("usage: %s [-v] [-c FILE] [-o PATH] <URL>\n", cmd);
  printf("  -v  verify the https certificate (default: not verified)\n");
  printf("  -c  with -v, also trust the PEM certificates in FILE\n");
}

static char *
abspath(const char *relpath) {
  char buf[PATH_MAX];
  if(relpath[0] == '/') {
    strncpy(buf, relpath, sizeof(buf));
  } else {
    snprintf(buf, sizeof(buf), "%s/%s", getenv("PWD"), relpath);
  }
  return strdup(buf);
}

int
main(int argc, char **argv) {
  int fdout = STDOUT_FILENO;
  int insecure = 1;
  char *extra_ca = NULL;
  char *path = NULL;
  int error = 0;
  int c;

  if(argc < 2) {
    http_usage(argv[0]);
    return 1;
  }

  while((c = getopt(argc, argv, "kvc:o:")) != -1) {
    switch(c) {
      case 'k':
        insecure = 1;
        break;
      case 'v':
        insecure = 0;
        break;
      case 'c':
        extra_ca = abspath(optarg);
        break;
      case 'o':
        path = abspath(optarg);
        break;
      default:
        http_usage(argv[0]);
        return 1;
    }
  }

  if(optind >= argc) {
    http_usage(argv[0]);
    return 1;
  }

  if(path
     && (fdout = open(path, O_WRONLY | O_TRUNC | O_CREAT, S_IRUSR | S_IWUSR))
            < 0) {
    perror(path);
    return 1;
  }

  if(!(error = http_init("http_get/1.0", argv[optind], insecure, extra_ca))) {
    error = http_get(fdout);
  }

  http_fini();

  return error;
}
