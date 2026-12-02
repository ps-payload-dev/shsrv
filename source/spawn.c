/* Copyright (C) 2024 John Törnblom
   Copyright (C) 2026 ItsJokerZz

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

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/types.h>

#include "log.h"
#include "spawn.h"

#define LOADER_PORT 9021

static int
connect_loader(void) {
  struct sockaddr_in addr;
  int fd;

  if((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    return -1;
  }

  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(LOADER_PORT);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

  if(connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
    close(fd);
    return -1;
  }

  return fd;
}

static int
write_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = buf;
  ssize_t n;

  while(len) {
    if((n = write(fd, p, len)) <= 0) {
      if(n < 0 && errno == EINTR) {
        continue;
      }
      return -1;
    }
    p += n;
    len -= n;
  }

  return 0;
}

/* Percent-encodes s. With escape_space, a space or backslash gets an escaped
 * backslash in front so the loader's split on spaces keeps it in one arg. */
static size_t
encode(const char *s, char *out, int escape_space) {
  static const char hex[] = "0123456789ABCDEF";
  size_t n = 0;

  for(; *s; s++) {
    unsigned char c = *s;

    if(escape_space && (c == ' ' || c == '\\')) {
      out[n++] = '%';
      out[n++] = hex[('\\' >> 4) & 15];
      out[n++] = hex['\\' & 15];
    }

    if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
       || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
      out[n++] = c;
    } else {
      out[n++] = '%';
      out[n++] = hex[c >> 4];
      out[n++] = hex[c & 15];
    }
  }
  out[n] = 0;

  return n;
}

static char *
build_request(char *const argv[], size_t elf_size, size_t *len) {
  const char *name = argv && argv[0] ? argv[0] : "payload.elf";
  size_t cap = 512 + 6 * strlen(name);
  char *req;
  size_t n;

  for(int i = 1; argv && argv[i]; i++) {
    cap += 12 * strlen(argv[i]) + 8;
  }

  if(!(req = malloc(cap))) {
    return 0;
  }

  n = snprintf(req, cap, "POST /");
  n += encode(name, req + n, 0);
  n += snprintf(req + n, cap - n, "?args=");
  for(int i = 1; argv && argv[i]; i++) {
    if(i > 1) {
      n += snprintf(req + n, cap - n, "%%20");
    }
    n += encode(argv[i], req + n, 1);
  }
  n += snprintf(req + n, cap - n,
                " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %zu\r\n"
                "Connection: close\r\n\r\n",
                elf_size);
  *len = n;

  return req;
}

/* Posts the ELF to the loader and copies its output to stdio, skipping the
 * HTTP headers. head tracks the "\r\n\r\n" match across read boundaries. */
static int
relay(int stdio, const uint8_t *elf, size_t elf_size, char *const argv[]) {
  char buf[4096];
  size_t req_len;
  char *req;
  size_t head = 0;
  int in_body = 0;
  ssize_t n;
  int fd;

  if((fd = connect_loader()) < 0) {
    LOG_PERROR("connect to elfldr");
    return 1;
  }

  if(!(req = build_request(argv, elf_size, &req_len))) {
    close(fd);
    return 1;
  }

  if(write_all(fd, req, req_len) || write_all(fd, elf, elf_size)) {
    LOG_PERROR("send to elfldr");
    free(req);
    close(fd);
    return 1;
  }
  free(req);

  while((n = read(fd, buf, sizeof(buf))) > 0) {
    ssize_t off = 0;

    if(!in_body) {
      for(; off < n; off++) {
        static const char end[] = "\r\n\r\n";
        head = (buf[off] == end[head]) ? head + 1 : (buf[off] == '\r');
        if(head == 4) {
          in_body = 1;
          off++;
          break;
        }
      }
    }

    if(in_body && off < n && write_all(stdio, buf + off, n - off)) {
      break;
    }
  }

  close(fd);

  return 0;
}

pid_t
shsrv_spawn(int stdio, char *const argv[], const uint8_t *elf,
            size_t elf_size) {
  pid_t pid;

  LOG_PRINTF("[spawn] sending %s (%zu bytes) to elfldr\n",
             argv && argv[0] ? argv[0] : "payload.elf", elf_size);

  if((pid = fork()) < 0) {
    LOG_PERROR("fork");
    return -1;
  }

  if(!pid) {
    _exit(relay(stdio, elf, elf_size, argv));
  }

  return pid;
}
