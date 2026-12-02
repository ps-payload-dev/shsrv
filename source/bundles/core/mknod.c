/* Copyright (C) 2021 John Törnblom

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

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>

#include "_common.h"

static int
mknod_main(int argc, char **argv) {
  const char *cp;
  int mode;
  int major;
  int minor;

  mode = 0666;

  if(argc < 3) {
    fprintf(stderr, "%s: missing operand\n", argv[0]);
    return -1;
  }

  if(strcmp(argv[2], "p") == 0) {
    if(mkfifo(argv[1], mode) < 0) {
      perror(argv[1]);
      return 1;
    }
    return 0;
  }

  if(argc < 5) {
    fprintf(stderr, "usage: %s <name> b|c <major> <minor> | <name> p\n",
            argv[0]);
    return 1;
  }

  if(strcmp(argv[2], "b") == 0) {
    mode |= S_IFBLK;
  } else if(strcmp(argv[2], "c") == 0) {
    mode |= S_IFCHR;
  } else {
    fprintf(stderr, "Bad device type\n");
    return 1;
  }

  major = 0;
  cp = argv[3];

  while(isdigit(*cp)) {
    major = major * 10 + *cp++ - '0';
  }

  if(*cp || (major < 0) || (major > 255)) {
    fprintf(stderr, "Bad major number\n");
    return 1;
  }

  minor = 0;
  cp = argv[4];

  while(isdigit(*cp)) {
    minor = minor * 10 + *cp++ - '0';
  }

  if(*cp || (minor < 0) || (minor > 255)) {
    fprintf(stderr, "Bad minor number\n");
    return 1;
  }

  if(syscall(SYS_mknod, argv[1], mode, makedev(major, minor)) < 0) {
    perror(argv[1]);
    return 1;
  }

  return 0;
}

__attribute__((constructor)) static void
mknod_constructor(void) {
  builtin_cmd_define("mknod", "create a special file", mknod_main, true);
}
