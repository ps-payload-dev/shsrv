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

int sceNetInit();
int sceNetPoolCreate(const char *, int, int);
int sceNetPoolDestroy(int);

int sceSslInit(size_t);
int sceSslTerm(int);

int sceHttpInit(int, int, size_t);
int sceHttpTerm(int);

typedef struct ssl_data {
  char *ptr;
  size_t size;
} ssl_data_t;

int sceHttpsLoadCert(int, int, const ssl_data_t **, const ssl_data_t *,
                     const ssl_data_t *);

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

#define SCE_HTTP_VERSION_1_1 2
#define SCE_HTTP_METHOD_GET 0

#define HTTP_RESOLVE_TIMEOUT_US (4 * 1000 * 1000)
#define HTTP_CONNECT_TIMEOUT_US (6 * 1000 * 1000)
#define HTTP_SEND_TIMEOUT_US (6 * 1000 * 1000)
#define HTTP_RECV_TIMEOUT_US (8 * 1000 * 1000)

#include "roots.inc"

static ssl_data_t g_roots[2];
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

/* Brings up net, ssl and http contexts in the order the SCE libraries
 * require, each feeding the next. Root certs are loaded only for https.
 * http_fini() tears the same ids down in reverse. */
static int
http_init(const char *agent, const char *url) {
  if(http_step("sceNetInit", sceNetInit()) < 0) {
    return -1;
  }

  g_libnetMemId = sceNetPoolCreate("http_get", 64 * 1024, 0);
  if(http_step("sceNetPoolCreate", g_libnetMemId) < 0) {
    return -1;
  }

  g_libsslCtxId = sceSslInit(512 * 1024);
  if(http_step("sceSslInit", g_libsslCtxId) < 0) {
    return -1;
  }

  g_libhttpCtxId = sceHttpInit(g_libnetMemId, g_libsslCtxId, 256 * 1024);
  if(http_step("sceHttpInit", g_libhttpCtxId) < 0) {
    return -1;
  }

  g_roots[0].ptr = (char *)ISRG_ROOT_X1;
  g_roots[0].size = sizeof(ISRG_ROOT_X1);
  g_roots[1].ptr = (char *)ISRG_ROOT_X2;
  g_roots[1].size = sizeof(ISRG_ROOT_X2);

  const ssl_data_t *roots[2] = { &g_roots[0], &g_roots[1] };

  if(!strncmp(url, "https:", 6)) {
    http_step("sceHttpsLoadCert",
              sceHttpsLoadCert(g_libhttpCtxId, 2, roots, NULL, NULL));
  }

  g_tmplId = sceHttpCreateTemplate(g_libhttpCtxId, agent, SCE_HTTP_VERSION_1_1, 1);
  if(http_step("sceHttpCreateTemplate", g_tmplId) < 0) {
    return -1;
  }

  g_connId = sceHttpCreateConnectionWithURL(g_tmplId, url, 0);
  if(http_step("sceHttpCreateConnectionWithURL", g_connId) < 0) {
    return -1;
  }

  g_reqId = sceHttpCreateRequestWithURL(g_connId, SCE_HTTP_METHOD_GET, url, 0);
  if(http_step("sceHttpCreateRequestWithURL", g_reqId) < 0) {
    return -1;
  }

  sceHttpSetResolveTimeOut(g_reqId, HTTP_RESOLVE_TIMEOUT_US);
  sceHttpSetConnectTimeOut(g_reqId, HTTP_CONNECT_TIMEOUT_US);
  sceHttpSetSendTimeOut(g_reqId, HTTP_SEND_TIMEOUT_US);
  sceHttpSetRecvTimeOut(g_reqId, HTTP_RECV_TIMEOUT_US);

  return 0;
}

static int
http_get(int outfd) {
  char buf[0x1000];
  int length = -1;
  int status = -1;

  if(http_step("sceHttpSendRequest", sceHttpSendRequest(g_reqId, NULL, 0))
     < 0) {
    return -1;
  }

  if(http_step("sceHttpGetStatusCode", sceHttpGetStatusCode(g_reqId, &status))
     < 0) {
    return -1;
  }

  if(status == 200) {
    while((length = sceHttpReadData(g_reqId, buf, sizeof(buf) - 1)) > 0) {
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
  if(g_reqId >= 0) {
    sceHttpDeleteRequest(g_reqId);
  }

  if(g_connId >= 0) {
    sceHttpDeleteConnection(g_connId);
  }

  if(g_tmplId >= 0) {
    sceHttpDeleteTemplate(g_tmplId);
  }

  if(g_libhttpCtxId >= 0) {
    sceHttpTerm(g_libhttpCtxId);
  }

  if(g_libsslCtxId >= 0) {
    sceSslTerm(g_libsslCtxId);
  }

  if(g_libnetMemId >= 0) {
    sceNetPoolDestroy(g_libnetMemId);
  }
}

static void
http_usage(const char *cmd) {
  printf("usage: %s [-o PATH] <URL>\n", cmd);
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
  char *path = NULL;
  int error = 0;
  int c;

  if(argc < 2) {
    http_usage(argv[0]);
    return 1;
  }

  while((c = getopt(argc, argv, "o:")) != -1) {
    switch(c) {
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

  if(!(error = http_init("http_get/1.0", argv[optind]))) {
    error = http_get(fdout);
  }

  http_fini();

  return error;
}
