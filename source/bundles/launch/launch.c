/* Copyright (C) 2024 John Törnblom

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

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/wait.h>

typedef struct app_launch_ctx {
  uint32_t structsize;
  uint32_t user_id;
  uint32_t app_opt;
  uint64_t crash_report;
  uint32_t check_flag;
} app_launch_ctx_t;

int sceUserServiceInitialize(void *);
int sceUserServiceGetForegroundUser(uint32_t *user_id);
void sceUserServiceTerminate(void);

int sceSystemServiceLaunchWebBrowser(const char *uri, void *param);
int sceSystemServiceLaunchApp(const char *title_id, char **argv,
                              app_launch_ctx_t *ctx);

typedef struct shellui_launch_param {
  uint32_t size;
  int32_t user_id;
} shellui_launch_param_t;

int sceKernelLoadStartModule(const char *path, unsigned long args,
                             const void *argp, unsigned int flags, void *opt,
                             int *res);
int sceKernelDlsym(int handle, const char *symbol, void **addr);

/* Loads libSceShellUIUtil at runtime, trying each known location, and
 * resolves its launch functions with dlsym since no stub library is linked. */
static int
launch_by_shellui(const char *uri) {
  int (*initialize)(void) = 0;
  int (*launch)(const char *, shellui_launch_param_t *) = 0;
  shellui_launch_param_t param;
  int handle;

  static const char *paths[] = {
    "/system/common/lib/libSceShellUIUtil.sprx",
    "/system/priv/lib/libSceShellUIUtil.sprx",
    "libSceShellUIUtil.sprx",
  };

  handle = -1;

  for(int i = 0; i < 3 && handle < 0; i++) {
    handle = sceKernelLoadStartModule(paths[i], 0, 0, 0, 0, 0);
    if(handle < 0) {
      fprintf(stderr, "load %s: 0x%08x\n", paths[i], handle);
    }
  }

  if(handle < 0) {
    return -1;
  }

  sceKernelDlsym(handle, "sceShellUIUtilInitialize", (void **)&initialize);
  sceKernelDlsym(handle, "sceShellUIUtilLaunchByUri", (void **)&launch);

  if(!initialize || !launch) {
    return -1;
  }

  initialize();

  param.size = sizeof(param);
  param.user_id = -1;

  return launch(uri, &param);
}

static int
open_url(const char *url) {
  int err = launch_by_shellui(url);

  if(!err) {
    return EXIT_SUCCESS;
  }

  fprintf(stderr, "sceShellUIUtilLaunchByUri: 0x%08x\n", err);

  if(sceSystemServiceLaunchWebBrowser(url, NULL)) {
    perror("sceSystemServiceLaunchWebBrowser");
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

static int
launch_browser(int argc, char **argv) {
  if(argc < 2) {
    fprintf(stderr, "usage: %s <URL>\n", argv[0]);
    return EXIT_FAILURE;
  }

  alarm(5);

  return open_url(argv[1]);
}

static int
launch_app(int argc, char **argv) {
  app_launch_ctx_t ctx = { 0 };

  if(argc < 2) {
    fprintf(stderr, "usage: %s <APPID>\n", argv[0]);
    return EXIT_FAILURE;
  }

  if(sceUserServiceGetForegroundUser(&ctx.user_id)) {
    perror("sceUserServiceGetForegroundUser");
    return EXIT_FAILURE;
  }

  if(ctx.user_id == (uint32_t)-1) {
    fprintf(stderr, "no foreground user (is an error dialog open?)\n");
    return EXIT_FAILURE;
  }

  if(sceSystemServiceLaunchApp(argv[1], &argv[1], &ctx) < 0) {
    perror("sceSystemServiceLaunchApp");
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}

static int g_saved_stdout = -1;
static int g_saved_stderr = -1;

/* The system libraries print their own diagnostics, and the fallback between
 * the launch methods is expected, so hide all output while launching. */
static void
quiet_begin(void) {
  int null = open("/dev/null", O_WRONLY);

  if(null < 0) {
    return;
  }

  fflush(NULL);
  g_saved_stdout = dup(STDOUT_FILENO);
  g_saved_stderr = dup(STDERR_FILENO);
  dup2(null, STDOUT_FILENO);
  dup2(null, STDERR_FILENO);
  close(null);
}

static void
quiet_end(void) {
  fflush(NULL);

  if(g_saved_stdout >= 0) {
    dup2(g_saved_stdout, STDOUT_FILENO);
    close(g_saved_stdout);
    g_saved_stdout = -1;
  }

  if(g_saved_stderr >= 0) {
    dup2(g_saved_stderr, STDERR_FILENO);
    close(g_saved_stderr);
    g_saved_stderr = -1;
  }
}

static int
browse_quietly(int argc, char **argv) {
  int err;

  if(argc < 2) {
    return launch_browser(argc, argv);
  }

  quiet_begin();
  if(sceUserServiceInitialize(0)) {
    quiet_end();
    perror("sceUserServiceInitialize");
    return EXIT_FAILURE;
  }

  err = launch_browser(argc, argv);
  sceUserServiceTerminate();
  quiet_end();

  if(err) {
    fprintf(stderr, "browse: unable to open %s\n", argv[1]);
  }

  return err;
}

int
main(int argc, char **argv) {
  if(!strcmp(argv[0], "browse")) {
    return browse_quietly(argc, argv);
  }

  if(sceUserServiceInitialize(0)) {
    perror("sceUserServiceInitialize");
    return EXIT_FAILURE;
  }

  atexit(sceUserServiceTerminate);

  if(!strcmp(argv[0], "launch")) {
    return launch_app(argc, argv);
  }

  fprintf(stderr, "%s: unknown command\n", argv[0]);

  return EXIT_FAILURE;
}
