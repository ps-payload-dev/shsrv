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

#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>

#include <sys/wait.h>

#include <ptrace.h>

#include "_common.h"

static int
ispid(const char *s) {
  char buf[7];
  snprintf(buf, sizeof buf, "%d", atoi(s));

  return strncmp(buf, s, sizeof buf) == 0;
}

/* Attaches to the target with ptrace and, for stdout then stderr, injects
 * our fd into it: rdup copies our fd into the target, then the old fd is
 * closed, the copy dup2'd over it and the temporary closed. */
static int
reptyr_main(int argc, char **argv) {
  pid_t pid;
  int fd;

  if(argc < 2 || !ispid(argv[1])) {
    printf("usage: %s <pid>\n", argv[0]);
    return EXIT_FAILURE;
  }

  pid = atoi(argv[optind]);

  if(pt_attach(pid)) {
    perror("pt_attach");
    return EXIT_FAILURE;
  }

  fd = pt_rdup(pid, getpid(), STDOUT_FILENO);
  pt_close(pid, STDOUT_FILENO);
  pt_dup2(pid, fd, STDOUT_FILENO);
  pt_close(pid, fd);

  fd = pt_rdup(pid, getpid(), STDERR_FILENO);
  pt_close(pid, STDERR_FILENO);
  pt_dup2(pid, fd, STDERR_FILENO);
  pt_close(pid, fd);

  if(pt_detach(pid, SIGCONT)) {
    perror("pt_detach");
    return EXIT_FAILURE;
  }

  return 0;
}

__attribute__((constructor)) static void
reptyr_constructor(void) {
  builtin_cmd_define("reptyr",
                     "transfer stdio of a running process to the shell",
                     reptyr_main, true);
}
