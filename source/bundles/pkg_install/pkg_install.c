/* Copyright (C) 2025 John Törnblom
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

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/stat.h>

#include "log.h"

int sceAppInstUtilInitialize(void);

#ifdef __PROSPERO__

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

typedef struct pkg_metadata {
  const char *uri;
  const char *ex_uri;
  const char *playgo_scenario_id;
  const char *content_id;
  const char *content_name;
  const char *icon_url;
  uint32_t slot;
  uint32_t is_playgo_enabled;
} pkg_metadata_t;

typedef struct pkg_info {
  char content_id[48];
  int type;
  int platform;
} pkg_info_t;

typedef struct playgo_info {
  char languages[30][8];
  char scenario_ids[64][3];
  char content_ids[64][48];
  long unknown[810];
} playgo_info_t;

_Static_assert(sizeof(pkg_metadata_t) == 0x38, "pkg metadata ABI mismatch");
_Static_assert(sizeof(playgo_info_t) == 0x2700, "playgo info ABI mismatch");

int sceAppInstUtilInstallByPackage(const pkg_metadata_t *, pkg_info_t *,
                                   playgo_info_t *);

#define PKG_CNT_MAGIC 0x7f434e54u
#define PKG_FIH_MAGIC 0x7f464948u
#define PKG_LIH_MAGIC 0x7f4c4948u
#define PKG_HEADER_SIZE 0xa0

static uint32_t
read_be32(const uint8_t *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8
       | (uint32_t)p[3];
}

static uint64_t
read_le64(const uint8_t *p) {
  uint64_t v = 0;

  for(int i = 7; i >= 0; i--) {
    v = v << 8 | p[i];
  }

  return v;
}

/* Reads the 36 character content id from the header of a pkg, looking
 * through the wrapper that PS5 packages put around the container. */
static int
pkg_read_content_id(const char *path, char *content_id) {
  uint8_t header[PKG_HEADER_SIZE];
  uint64_t container = 0;
  uint32_t magic;
  int fd;

  if((fd = open(path, O_RDONLY)) < 0) {
    return -1;
  }

  if(pread(fd, header, sizeof(header), 0) != (ssize_t)sizeof(header)) {
    close(fd);
    return -1;
  }

  magic = read_be32(header);
  if(magic == PKG_FIH_MAGIC) {
    container = read_le64(header + 0x58);
  } else if(magic == PKG_LIH_MAGIC) {
    container = read_le64(header + 0x30);
  } else if(magic != PKG_CNT_MAGIC) {
    close(fd);
    return -1;
  }

  if(container
     && pread(fd, header, sizeof(header), (off_t)container)
            != (ssize_t)sizeof(header)) {
    close(fd);
    return -1;
  }
  close(fd);

  if(read_be32(header) != PKG_CNT_MAGIC) {
    return -1;
  }

  memcpy(content_id, header + 0x40, 36);
  content_id[36] = 0;

  return 0;
}

/* Installs a pkg given as a URL or as a path to a file on the console. */
int
main(int argc, char **argv) {
  playgo_info_t playgoinfo = { 0 };
  pkg_info_t pkginfo = { 0 };
  pkg_metadata_t metainfo = { .playgo_scenario_id = "",
                              .content_name = "",
                              .content_id = "",
                              .icon_url = "",
                              .ex_uri = "",
                              .uri = "" };
  char content_id[37] = "";
  char uri[PATH_MAX + 8];
  const char *name;
  int result;

  if(argc < 2) {
    printf("Usage: %s URL|PKG_PATH\n", argv[0]);
    return -1;
  }

  name = argv[1];
  for(int i = 0; argv[1][i]; i++) {
    if(argv[1][i] == '/') {
      name = argv[1] + i + 1;
    }
  }

  if(strstr(argv[1], "://")) {
    metainfo.uri = argv[1];
  } else {
    struct stat st;

    if(stat(argv[1], &st)) {
      perror(argv[1]);
      return -1;
    }

    if(pkg_read_content_id(argv[1], content_id)) {
      fprintf(stderr, "%s: not a valid pkg\n", argv[1]);
      return -1;
    }

    /* /data is only reachable by the installer through /user/data */
    if(!strncmp(argv[1], "/data/", 6)) {
      snprintf(uri, sizeof(uri), "/user%s", argv[1]);
    } else {
      snprintf(uri, sizeof(uri), "%s", argv[1]);
    }

    metainfo.uri = uri;
    metainfo.content_id = content_id;
  }
  metainfo.content_name = name;

  if(sceAppInstUtilInitialize()) {
    fprintf(stderr, "sceAppInstUtilInitialize failed\n");
    return -1;
  }

  result = sceAppInstUtilInstallByPackage(&metainfo, &pkginfo, &playgoinfo);
  LOG_PRINTF("sceAppInstUtilInstallByPackage(%s): 0x%x\n", metainfo.uri,
             result);
  if(result) {
    fprintf(stderr, "install failed: 0x%08x\n", result);
  }

  return result;
}

#else

int sceAppInstUtilAppInstallPkg(const char *, int);

#define EXDEV_RESULT ((int)0x80020012)

/* Maps /data/ paths to /user/data/, the path the installer can reach without
 * a cross-device (EXDEV) failure. */
static const char *
same_device_path(const char *path, char *buf, size_t size) {
  if(!strncmp(path, "/data/", 6)) {
    snprintf(buf, size, "/user/data/%s", path + 6);
    return buf;
  }

  return path;
}

static const char *
copy_to_same_device(const char *path, char *buf, size_t size) {
  const char *tmp = "/user/data/pkg_install_tmp.pkg";
  struct stat st;
  struct stat tst;
  char *chunk;
  ssize_t n;
  int in;
  int out;

  snprintf(buf, size, "%s", tmp);

  if(stat(path, &st)) {
    perror(path);
    return 0;
  }

  if(!stat(buf, &tst) && tst.st_dev == st.st_dev && tst.st_ino == st.st_ino) {
    return 0;
  }
  printf("Copying %s to %s (%lld bytes)\n", path, buf, (long long)st.st_size);
  LOG_PRINTF("copying %s to %s (%lld bytes)\n", path, buf,
             (long long)st.st_size);

  if((in = open(path, O_RDONLY)) < 0) {
    perror(path);
    return 0;
  }
  if((out = open(buf, O_WRONLY | O_CREAT | O_TRUNC, 0777)) < 0) {
    perror(buf);
    close(in);
    return 0;
  }
  if(!(chunk = malloc(0x100000))) {
    close(in);
    close(out);
    return 0;
  }

  while((n = read(in, chunk, 0x100000)) > 0) {
    if(write(out, chunk, n) != n) {
      perror(buf);
      n = -1;
      break;
    }
  }

  free(chunk);
  close(in);
  close(out);

  if(n < 0) {
    unlink(buf);
    return 0;
  }

  return buf;
}

/* Installs a pkg. If the installer fails with EXDEV the file is copied to
 * /user/data and the install retried once, then the temp copy is removed. */
int
main(int argc, char **argv) {
  char buf[4096];
  const char *path;
  struct stat st;
  int result;

  if(argc < 2) {
    printf("Usage: %s PKG_PATH\n", argv[0]);
    return -1;
  }

  if(stat(argv[1], &st)) {
    perror(argv[1]);
    return -1;
  }

  if(sceAppInstUtilInitialize()) {
    puts("sceAppInstUtilInitialize failed");
    LOG_PUTS("sceAppInstUtilInitialize failed");
    return -1;
  }

  path = same_device_path(argv[1], buf, sizeof(buf));
  LOG_PRINTF("installing %s (as %s, %lld bytes)\n", argv[1], path,
             (long long)st.st_size);

  result = sceAppInstUtilAppInstallPkg(path, 0);
  LOG_PRINTF("sceAppInstUtilAppInstallPkg: 0x%x\n", result);

  if(result == EXDEV_RESULT
     && (path = copy_to_same_device(argv[1], buf, sizeof(buf)))) {
    result = sceAppInstUtilAppInstallPkg(path, 0);
    LOG_PRINTF("retry from %s: 0x%x\n", path, result);
    unlink(path);
  }

  printf("sceAppInstUtilAppInstallPkg(%s): 0x%x\n", argv[1], result);
  return result;
}

#endif
