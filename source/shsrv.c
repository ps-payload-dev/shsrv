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

/*
 * Serve access to sh.elf.
 */
static int
serve_sh(uint16_t port, int notify_user) {
  struct sockaddr_in server_addr;
  struct sockaddr_in client_addr;

  char ip[INET_ADDRSTRLEN];
  char *argv[] = { "sh", 0 };
  struct ifaddrs *ifaddr;
  int ifaddr_wait = 1;
  socklen_t addr_len;
  int optval;
  int connfd;
  int srvfd;

  if(getifaddrs(&ifaddr) == -1) {
    LOG_PERROR("getifaddrs");
    exit(EXIT_FAILURE);
  }

  /*
   * Enumerate all AF_INET IPs
   */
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
    inet_ntop(AF_INET, &(in->sin_addr), ip, sizeof(ip));

    if(!strncmp("0.", ip, 2)) {
      continue;
    }
    ifaddr_wait = 0;
    if(notify_user) {
      notify("Serving shell on %s:%d (%s)", ip, port, ifa->ifa_name);
    }
    LOG_PRINTF("Serving shell on %s:%d (%s)\n", ip, port, ifa->ifa_name);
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
    return -1;
  }

  if(listen(srvfd, 5) != 0) {
    LOG_PERROR("listen");
    return -1;
  }

  while(1) {
    addr_len = sizeof(client_addr);
    if((connfd = accept(srvfd, (struct sockaddr *)&client_addr, &addr_len))
       < 0) {
      LOG_PERROR("accept");
      break;
    }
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
#if defined(__ORBIS__)
    elfldr_spawn_privileged(connfd, argv, sh_elf, sh_elf_len);
#else
    elfldr_spawn(connfd, argv, sh_elf, sh_elf_len);
#endif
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

/*
 * Launch shsrv.elf.
 */
int
main(void) {
  int notify_user = 1;
  int port = SHSRV_PORT;

  syscall(SYS_thr_set_name, -1, "shsrv.elf");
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
