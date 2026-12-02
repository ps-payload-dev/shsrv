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

#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <signal.h>
#include <ctype.h>
#include <unistd.h>

#include "_common.h"

static const char *const sigtab[]
    = { "",     "HUP",  "INT",    "QUIT", "ILL",   "TRAP", "ABRT", "EMT",
        "FPE",  "KILL", "BUS",    "SEGV", "SYS",   "PIPE", "ALRM", "TERM",
        "URG",  "STOP", "TSTP",   "CONT", "CHLD",  "TTIN", "TTOU", "IO",
        "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "INFO", "USR1", "USR2" };

static int
parse_sig(const char *s) {
  if(isdigit((unsigned char)s[0])) {
    char *end = NULL;
    long n = strtol(s, &end, 10);

    return (*end || n < 0 || n >= (long)(sizeof(sigtab) / sizeof(sigtab[0])))
               ? -1
               : (int)n;
  }

  if(!strncmp(s, "SIG", 3)) {
    s += 3;
  }

  for(int i = 1; i < (int)(sizeof(sigtab) / sizeof(sigtab[0])); i++) {
    if(!strcmp(s, sigtab[i])) {
      return i;
    }
  }

  return -1;
}

static int
ispid(const char *s) {
  char buf[7];
  snprintf(buf, sizeof buf, "%d", atoi(s));

  return strncmp(buf, s, sizeof buf) == 0;
}

static int
kill_main(int argc, char **argv) {
  pid_t pid;
  int sig = SIGTERM;
  int c;

  if(argc > 2 && argv[1][0] == '-' && argv[1][1] && strcmp(argv[1], "-s")) {
    sig = parse_sig(argv[1] + 1);
    argv[1] = argv[0];
    argv++;
    argc--;
  }

  while((c = getopt(argc, argv, "s:")) != -1) {
    switch(c) {
      case 's':
        sig = parse_sig(optarg);
        break;
    }
  }

  if(optind >= argc || !ispid(argv[optind]) || sig < 0) {
    printf("usage: %s [-s signum | -signum] <pid>\n", argv[0]);
    return EXIT_FAILURE;
  }

  pid = atoi(argv[optind]);

  if(kill(pid, sig)) {
    perror(argv[0]);
    return -1;
  }

  return 0;
}

__attribute__((constructor)) static void
kill_constructor(void) {
  builtin_cmd_define("kill", "Send signal to a process", kill_main, true);
}
