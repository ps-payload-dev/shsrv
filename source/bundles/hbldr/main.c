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

#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/wait.h>

#include "builtin.h"
#include "spawn.h"
#include <elfldr.h>

#include "hbldr.elf.inc"

#ifndef __PROSPERO__
/* Finds a program the way the shell does: a name with a slash is used as is,
 * anything else is looked up in PATH. */
static int
hbldr_find(const char *name, char *path) {
  const char *dirs = getenv("PATH");
  char *copy;
  char *dir;
  char *state = 0;

  if(strchr(name, '/')) {
    snprintf(path, PATH_MAX, "%s", name);
    return access(path, R_OK);
  }
  if(!dirs || !(copy = strdup(dirs))) {
    return -1;
  }
  for(dir = strtok_r(copy, ":", &state); dir; dir = strtok_r(0, ":", &state)) {
    snprintf(path, PATH_MAX, "%s/%s", dir, name);
    if(!access(path, R_OK)) {
      free(copy);
      return 0;
    }
  }
  free(copy);

  return -1;
}

static uint8_t *
hbldr_read(const char *path, size_t *size) {
  uint8_t *buf = 0;
  long len;
  FILE *file;

  if(!(file = fopen(path, "rb"))) {
    perror(path);
    return 0;
  }
  if(fseek(file, 0, SEEK_END) || (len = ftell(file)) < 0
     || fseek(file, 0, SEEK_SET) || !(buf = malloc(len ? len : 1))
     || fread(buf, 1, len, file) != (size_t)len) {
    perror(path);
    free(buf);
    buf = 0;
  } else {
    *size = len;
  }
  fclose(file);

  return buf;
}

/* PS4 has no fake-app takeover that works, so the homebrew is started by
 * elfldr like any other program, with the shell's stdio. */
static int
hbldr_run(int argc, char **argv) {
  char path[PATH_MAX];
  uint8_t *elf;
  size_t size = 0;
  int status;
  pid_t pid;

  if(argc < 2) {
    printf("usage: %s <FILENAME>\n", argv[0]);
    return -1;
  }
  if(!strcmp(argv[0], "hbdbg")) {
    puts("hbdbg is not available on PS4");
    return -1;
  }
  if(hbldr_find(argv[1], path)) {
    printf("%s: command not found\n", argv[1]);
    return -1;
  }
  if(!(elf = hbldr_read(path, &size))) {
    return -1;
  }
  if(elfldr_sanity_check(elf, size)) {
    puts("Invalid ELF file");
    free(elf);
    return -1;
  }

  pid = shsrv_spawn(STDOUT_FILENO, argv + 1, elf, size);
  free(elf);
  if(pid < 0 || waitpid(pid, &status, WUNTRACED) < 0) {
    return -1;
  }

  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
#endif

static int
hbldr_main(int argc, char **argv) {
  int status;
  pid_t res;
  pid_t pid;

#ifndef __PROSPERO__
  return hbldr_run(argc, argv);
#endif

  if((pid = shsrv_spawn(STDOUT_FILENO, argv, hbldr_elf, hbldr_elf_len)) < 0) {
    return -1;
  }

  if((res = waitpid(pid, &status, WUNTRACED)) < 0) {
    return -1;
  }

  if(WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }

  return -1;
}

__attribute__((constructor)) static void
hbldr_constructor(void) {
  builtin_cmd_define("hbldr", "load a homebrew and start it", hbldr_main,
                     false);
  builtin_cmd_define("hbdbg", "load a homebrew and wait for a debugger",
                     hbldr_main, false);
}
