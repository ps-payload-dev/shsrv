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

typedef struct pkg_metadata {
  const char *uri;
  const char *ex_uri;
  const char *playgo_scenario_id;
  const char *content_id;
  const char *content_name;
  const char *icon_url;
} pkg_metadata_t;

typedef struct pkg_info {
  char content_id[48];
  int type;
  int platform;
} pkg_info_t;

typedef struct playgo_info {
  char lang[8][30];
  char scenario_ids[3][64];
  char content_ids[64];
  long unknown[810];
} playgo_info_t;

int sceAppInstUtilInstallByPackage(const pkg_metadata_t *, pkg_info_t *,
                                   playgo_info_t *);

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

  if(argc < 2) {
    printf("Usage: %s URL\n", argv[0]);
    return -1;
  }

  if(sceAppInstUtilInitialize()) {
    return -1;
  }

  metainfo.uri = argv[1];
  for(int i = 0; metainfo.uri[i]; i++) {
    if(metainfo.uri[i] == '/') {
      metainfo.content_name = metainfo.uri + i + 1;
    }
  }

  return sceAppInstUtilInstallByPackage(&metainfo, &pkginfo, &playgoinfo);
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
  LOG_PRINTF("[pkg_install] copying %s to %s (%lld bytes)\n", path, buf,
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
    LOG_PUTS("[pkg_install] sceAppInstUtilInitialize failed");
    return -1;
  }

  path = same_device_path(argv[1], buf, sizeof(buf));
  LOG_PRINTF("[pkg_install] installing %s (as %s, %lld bytes)\n", argv[1], path,
             (long long)st.st_size);

  result = sceAppInstUtilAppInstallPkg(path, 0);
  LOG_PRINTF("[pkg_install] sceAppInstUtilAppInstallPkg: 0x%x\n", result);

  if(result == EXDEV_RESULT
     && (path = copy_to_same_device(argv[1], buf, sizeof(buf)))) {
    result = sceAppInstUtilAppInstallPkg(path, 0);
    LOG_PRINTF("[pkg_install] retry from %s: 0x%x\n", path, result);
    unlink(path);
  }

  printf("sceAppInstUtilAppInstallPkg(%s): 0x%x\n", argv[1], result);
  return result;
}

#endif
