# shsrv

This is a simple telnet-like server that can be executed on a PS4 or PS5 that
has been jailbroken and is running an ELF loader. The server provides connected
clients with a couple of basic UNIX-like commands, e.g., cd, mkdir, stat, and
the ability to run payloads stored on the console's filesystem. It listens on
port 2323.

This project is based on [John Törnblom](https://github.com/john-tornblom)'s
[shsrv project][upstream]. It builds with the unified [payload SDK][sdk] and
uses [elfldr][elfldr] and [lib-ptrace][ptrace].

## Quick-start

To deploy shsrv, first make sure [elfldr][elfldr] is running, then load the
payload and connect using a telnet client by issuing the following commands
(substitute `ps4` for `ps5` where appropriate):

```console
PS5_HOST=ps5
PS5_PORT=9021
nc -q0 "$PS5_HOST" "$PS5_PORT" < build/ps5/shsrv-ps5.elf
telnet "$PS5_HOST" 2323
```

## Usage

There are a handful of rudimentary commands available, e.g., cd, ls, and mkdir.
Type `help` in a connected telnet shell for more information. For example, to
get a list of running processes:

```console
/$ ps
     PID      PPID     PGID      SID      UID           AuthId          Emul  State  AppId  TitleId  Command
...
      61        50       50       50        1 480000001000000e   Native SELF   SLEEP  000e    40112  SceSpZeroConf
      60        50       50       50        0 4800000000000028   Native SELF   SLEEP  000d    40153  ScePsNowClientDaemo
      59        50       50       50        0 4800000000000019   Native SELF   SLEEP  000c    40102  SceRemotePlay
      58        50       50       50        0 4800000000001004   Native SELF   SLEEP  000b    40039  SceMediaCoreServer
      57        50       50       50        0 4800000000000014   Native SELF   SLEEP  000a    40109  ScePartyDaemon
...
```

You can also run your own payloads by placing them in a folder included in the
PATH environment variable, which is initialized to `/user/homebrew/bin` and
`/mnt/usb0/homebrew/bin`.

To run payloads that use audio or video, you can use the hbldr command, e.g.,

```console
/$ hbldr ffplay /data/clip.mp4
```

Also, if you want to debug such homebrew with gdb, you can launch them with
`hbdbg` instead of `hbldr`, which waits for a debugger:

```console
/$ hbdbg ffplay /data/clip.mp4
```

Note: `hbldr` and `hbdbg` currently only work on the PS5. They replace a
running system "big app" with the given payload, and no PS4 equivalent of that
trick has been confirmed against real hardware yet, so they refuse to run on
PS4.

## Building

Assuming you have the [payload SDK][sdk] installed on a Debian-flavored
operating system, the payload can be compiled using the following commands:

```console
sudo apt-get install xxd git
export PS5_PAYLOAD_SDK=/opt/ps-payload-sdk/ps5
make PLATFORM=ps5
```

For the PS4, set `PS4_PAYLOAD_SDK=/opt/ps-payload-sdk/ps4` and use
`make PLATFORM=ps4`. Build outputs are under `build/<platform>/`: PS4 produces
`build/ps4/shsrv-ps4.elf` and PS5 produces `build/ps5/shsrv-ps5.elf`. Object
files are under `build/<platform>/objects/`. Clean with
`make PLATFORM=ps5 clean` and format the sources with
`make PLATFORM=ps5 format`. One GitHub Actions workflow builds both consoles
with the [payload SDK][sdk] and uploads separate `shsrv-ps4` and `shsrv-ps5`
artifacts.

The Makefile clones [elfldr][elfldr] and [lib-ptrace][ptrace] into `deps/` as
needed and builds them for the selected console. To use another checkout or
source:

```console
make PLATFORM=ps5 ELFLDR_DIR=~/src/elfldr PTRACE_DIR=~/src/lib-ptrace
make PLATFORM=ps5 ELFLDR_REPO=https://example.com/elfldr.git
make PLATFORM=ps5 PTRACE_REPO=https://example.com/lib-ptrace.git
```

## Limitations

The login session is not attached to a TTY, so you cannot run homebrew that
alters terminal properties like window size etc. Furthermore, most of the
commands are only partially implemented. If you find some limitation extra
annoying, file a github issue and perhaps it will be addressed.

## Reporting Bugs

If you encounter problems with shsrv, please [file a github issue][issues].
If you plan on sending pull requests which affect more than a few lines of
code, please file an issue before you start to work on your changes. This will
allow us to discuss the solution properly before you commit time and effort.

## License

shsrv is licensed under the GPLv3+.

[sdk]: https://github.com/ps-payload-dev/sdk
[elfldr]: https://github.com/ps-payload-dev/elfldr
[ptrace]: https://github.com/ps-payload-dev/lib-ptrace
[issues]: https://github.com/ps-payload-dev/shsrv/issues/new
[upstream]: https://github.com/ps5-payload-dev/shsrv
