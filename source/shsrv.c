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

#include <errno.h>
#include <poll.h>
#include <time.h>
#include <sys/types.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/user.h>
#include <sys/wait.h>

#ifdef __PROSPERO__
#include <ps5/klog.h>
#else
#include <ps4/kernel.h>
#include <ps4/klog.h>
#endif

#include "sh.elf.inc"
#include "log.h"
#include <elfldr.h>
#include <notify.h>

#if defined(__ORBIS__)
/* Temporarily gives this process root credentials, full caps and the root
 * vnode/prison so the spawned shell inherits them, then restores the saved
 * values in reverse order. The goto labels unwind only what was changed. */
static pid_t
elfldr_spawn_privileged(int stdio, char *const argv[], const uint8_t *elf,
                        size_t elf_size) {
  const uint8_t privileged_caps[16] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  };
  uint8_t original_caps[sizeof(privileged_caps)];
  uint8_t qaflags[16];
  unsigned long original_prison;
  unsigned long original_rootdir;
  unsigned long original_jaildir;
  unsigned long authid;
  int original_uid;
  pid_t pid;
  int err = 0;

  LOG_PRINTF("PS4: elevating credentials before elfldr_spawn (pid=%d)\n",
             getpid());
  if(kernel_get_qaflags(qaflags)) {
    LOG_PERROR("kernel_get_qaflags");
    return -1;
  }
  qaflags[1] |= 3;
  if(kernel_set_qaflags(qaflags)) {
    LOG_PERROR("kernel_set_qaflags");
    return -1;
  }

  if(kernel_get_ucred_caps(-1, original_caps)) {
    LOG_PERROR("kernel_get_ucred_caps");
    return -1;
  }
  if((original_uid = kernel_get_ucred_uid(-1)) < 0) {
    LOG_PERROR("kernel_get_ucred_uid");
    return -1;
  }
  if(!(original_prison = kernel_get_ucred_prison(-1))) {
    LOG_PERROR("kernel_get_ucred_prison");
    return -1;
  }
  if(!(original_rootdir = kernel_get_proc_rootdir(-1))) {
    LOG_PERROR("kernel_get_proc_rootdir");
    return -1;
  }
  original_jaildir = kernel_get_proc_jaildir(-1);

  if(kernel_set_ucred_caps(-1, privileged_caps)) {
    LOG_PERROR("kernel_set_ucred_caps");
    return -1;
  }
  if(kernel_set_ucred_uid(-1, 0)) {
    LOG_PERROR("kernel_set_ucred_uid");
    err = -1;
    goto restore_caps;
  }
  if(kernel_set_ucred_prison(-1, KERNEL_ADDRESS_PRISON0)) {
    LOG_PERROR("kernel_set_ucred_prison");
    err = -1;
    goto restore_uid;
  }
  if(kernel_set_proc_rootdir(-1, KERNEL_ADDRESS_ROOTVNODE)) {
    LOG_PERROR("kernel_set_proc_rootdir");
    err = -1;
    goto restore_prison;
  }
  if(kernel_set_proc_jaildir(-1, KERNEL_ADDRESS_ROOTVNODE)) {
    LOG_PERROR("kernel_set_proc_jaildir");
    err = -1;
    goto restore_rootdir;
  }

  authid = kernel_get_ucred_authid(-1);
  LOG_PRINTF("PS4: credentials elevated (uid=%d->%d authid=0x%lx); "
             "starting shell ELF\n",
             original_uid, kernel_get_ucred_uid(-1), authid);
  pid = elfldr_spawn(stdio, argv, elf, elf_size);
  LOG_PRINTF("PS4: elfldr_spawn returned pid=%d errno=%d\n", pid, errno);

  if(kernel_set_proc_jaildir(-1, original_jaildir)) {
    LOG_PERROR("restore proc jaildir");
    err = -1;
  }
restore_rootdir:
  if(kernel_set_proc_rootdir(-1, original_rootdir)) {
    LOG_PERROR("restore proc rootdir");
    err = -1;
  }
restore_prison:
  if(kernel_set_ucred_prison(-1, original_prison)) {
    LOG_PERROR("restore ucred prison");
    err = -1;
  }
restore_uid:
  if(kernel_set_ucred_uid(-1, original_uid)) {
    LOG_PERROR("restore ucred uid");
    err = -1;
  }
restore_caps:
  if(kernel_set_ucred_caps(-1, original_caps)) {
    LOG_PERROR("restore ucred caps");
    err = -1;
  }

  return err ? -1 : pid;
}
#endif

/* Finds a process by thread name by walking the kern.proc.all sysctl
 * (mib 1.14.8) buffer of variable-sized kinfo_proc records. Pid is at
 * offset 72 and the name at offset 447 in the record. Skips our own pid. */
static pid_t
find_pid(const char *name) {
  int mib[4] = { 1, 14, 8, 0 };
  pid_t mypid = getpid();
  pid_t pid = -1;
  size_t buf_size;
  uint8_t *buf;

  if(sysctl(mib, 4, 0, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    return -1;
  }

  if(!(buf = malloc(buf_size))) {
    LOG_PERROR("malloc");
    return -1;
  }

  if(sysctl(mib, 4, buf, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    free(buf);
    return -1;
  }

  for(uint8_t *ptr = buf; ptr < (buf + buf_size);) {
    int ki_structsize = *(int *)ptr;
    pid_t ki_pid = *(pid_t *)&ptr[72];
    char *ki_tdname = (char *)&ptr[447];

    ptr += ki_structsize;
    if(!strcmp(name, ki_tdname) && ki_pid != mypid) {
      pid = ki_pid;
    }
  }

  free(buf);

  return pid;
}

static void
replace_old_instances(void) {
  static const char *const names[] = { "shsrv.elf", "sh" };
  pid_t pid;

  for(unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    for(int tries = 0; tries < 10 && (pid = find_pid(names[i])) > 0; tries++) {
      LOG_PRINTF("replacing %s (pid %d)\n", names[i], pid);
      if(kill(pid, SIGKILL)) {
        LOG_PERROR("kill");
        break;
      }
      sleep(1);
    }
  }
}

/* Detects a suspend/resume cycle: CLOCK_MONOTONIC stops while asleep but
 * wall time does not, so a jump of over 5s in their difference means resume. */
static int
resumed_from_suspend(void) {
  static time_t last_offset;
  static int known;
  struct timespec mono;
  time_t offset;
  int resumed;

  if(clock_gettime(CLOCK_MONOTONIC, &mono)) {
    return 0;
  }
  offset = time(0) - mono.tv_sec;
  resumed = known && offset - last_offset > 5;
  last_offset = offset;
  known = 1;

  return resumed;
}

/* Listens and spawns one shell per connection. Returns early (so main
 * reopens the socket) when no network is up, after resume from suspend, or
 * when the listener dies or keeps polling ready without yielding a client. */
static int
serve_sh(uint16_t port, int notify_user) {
  static int announced = 0;
  struct sockaddr_in server_addr;
  struct sockaddr_in client_addr;

  char ifname[64] = "";
  char ip[INET_ADDRSTRLEN] = "";
  char *argv[] = { "sh", 0 };
  struct ifaddrs *ifaddr;
  int ifaddr_wait = 1;
  socklen_t addr_len;
  int optval;
  int connfd;
  pid_t pid;
  int srvfd;

  if(getifaddrs(&ifaddr) == -1) {
    LOG_PERROR("getifaddrs");
    exit(EXIT_FAILURE);
  }

  for(struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
    if(ifa->ifa_addr == NULL) {
      continue;
    }

    if(ifa->ifa_addr->sa_family != AF_INET) {
      continue;
    }

    if(!strncmp("lo", ifa->ifa_name, 2)) {
      continue;
    }

    struct sockaddr_in *in = (struct sockaddr_in *)ifa->ifa_addr;
    char tmp[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(in->sin_addr), tmp, sizeof(tmp));

    if(!strncmp("0.", tmp, 2) || !strncmp("169.254.", tmp, 8)) {
      continue;
    }

    /* use the primary address of the console, ignore any others */
    strncpy(ip, tmp, sizeof(ip) - 1);
    strncpy(ifname, ifa->ifa_name, sizeof(ifname) - 1);
    ifaddr_wait = 0;
    break;
  }

  freeifaddrs(ifaddr);

  if(ifaddr_wait) {
    return 0;
  }

  if((srvfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    LOG_PERROR("socket");
    return -1;
  }

  if(setsockopt(srvfd, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int))
     < 0) {
    LOG_PERROR("setsockopt");
    return -1;
  }

  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  server_addr.sin_port = htons(port);

  if(bind(srvfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) != 0) {
    LOG_PERROR("bind");
    if(errno == EADDRINUSE) {
      LOG_PRINTF("shsrv is already running on port %d, exiting\n", port);
      notify("shsrv is already running on port %d", port);
      close(srvfd);
      exit(EXIT_FAILURE);
    }
    close(srvfd);
    return -1;
  }

  if(listen(srvfd, 5) != 0) {
    LOG_PERROR("listen");
    return -1;
  }

  if(!announced) {
    if(notify_user) {
      notify("Serving shell on %s:%d (%s)", ip, port, ifname);
    }
    LOG_PRINTF("Serving shell on %s:%d (%s)\n", ip, port, ifname);
    announced = 1;
  }

  fcntl(srvfd, F_SETFL, fcntl(srvfd, F_GETFL, 0) | O_NONBLOCK);

  int stale = 0;

  while(1) {
    struct pollfd pfd = { .fd = srvfd, .events = POLLIN };
    int ready = poll(&pfd, 1, 1000);

    if(!ready) {
      stale = 0;
    }
    if(resumed_from_suspend()) {
      LOG_PUTS("the system resumed, opening a new listener");
      break;
    }
    if(ready > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
      LOG_PUTS("the listener was lost, opening a new one");
      break;
    }

    addr_len = sizeof(client_addr);
    if((connfd = accept(srvfd, (struct sockaddr *)&client_addr, &addr_len))
       < 0) {
      if(errno == EINTR || errno == ECONNABORTED || errno == EAGAIN
         || errno == EWOULDBLOCK) {
        if(ready != 0 && ++stale >= 5) {
          LOG_PUTS("the listener went stale, opening a new one");
          break;
        }
        continue;
      }
      LOG_PERROR("accept");
      break;
    }
    stale = 0;
    fcntl(connfd, F_SETFL, fcntl(connfd, F_GETFL, 0) & ~O_NONBLOCK);
    LOG_PRINTF("serve_sh: accepted connfd %d\n", connfd);

    optval = 1;
    if(setsockopt(connfd, SOL_SOCKET, SO_KEEPALIVE, (char *)&optval,
                  sizeof(optval))) {
      LOG_PERROR("setsockopt");
      break;
    }

    optval = 1;
    if(setsockopt(connfd, IPPROTO_TCP, TCP_NODELAY, (char *)&optval,
                  sizeof(optval))) {
      LOG_PERROR("setsockopt");
      break;
    }

    LOG_PRINTF("serve_sh: calling elfldr_spawn\n");
    for(int attempt = 1; attempt <= 3; attempt++) {
#if defined(__ORBIS__)
      pid = elfldr_spawn_privileged(connfd, argv, sh_elf, sh_elf_len);
#else
      pid = elfldr_spawn(connfd, argv, sh_elf, sh_elf_len);
#endif
      if(pid >= 0) {
        break;
      }
      LOG_PRINTF("serve_sh: spawn attempt %d failed, retrying\n", attempt);
    }
    LOG_PRINTF("serve_sh: elfldr_spawn returned, closing connfd\n");
    close(connfd);
    while(waitpid(-1, NULL, WNOHANG) > 0) {
    }
  }

  return close(srvfd);
}

static void
init_stdio(void) {
  int fd = open("/dev/console", O_RDWR);

  close(STDERR_FILENO);
  close(STDOUT_FILENO);
  close(STDIN_FILENO);

  dup2(fd, STDIN_FILENO);
  dup2(fd, STDOUT_FILENO);
  dup2(fd, STDERR_FILENO);

  close(fd);
}

int
main(void) {
  int notify_user = 1;
  int port = SHSRV_PORT;

  syscall(SYS_thr_set_name, -1, "shsrv.elf");
  replace_old_instances();
  init_stdio();

  LOG_PRINTF("Shell server was compiled at %s %s\n", __DATE__, __TIME__);

#if defined(__ORBIS__)
  LOG_PRINTF("fw version: 0x%x\n", kernel_get_fw_version());
  unsigned long patch_check
      = kernel_find_pattern(KERNEL_ADDRESS_IMAGE_BASE, KERNEL_IMAGE_SIZE,
                            "48b8361000007e020000????????????????????????");
  uint8_t patch_bytes[6] = { 0 };
  if(patch_check
     && !kernel_copyout(patch_check + 22, patch_bytes, sizeof(patch_bytes))) {
    LOG_PRINTF("ptrace patch check at 0x%lx: %02x %02x %02x %02x %02x %02x\n",
               patch_check + 22, patch_bytes[0], patch_bytes[1],
               patch_bytes[2], patch_bytes[3], patch_bytes[4], patch_bytes[5]);
  } else {
    LOG_PRINTF("ptrace patch signature not found for read-only check\n");
  }
#endif

  while(1) {
    serve_sh(port, notify_user);
    notify_user = 0;
    sleep(3);
  }

  return 0;
}
