---
title: Check files as they are opened
description: Block infected files at open time on Linux with ClamAV's clamonacc and the exav daemon.
---

exav has no on-access scanner of its own. ClamAV's `clamonacc` is one: it uses
the kernel's fanotify to hold each open of a watched file until a daemon has
answered, and it works with the exav daemon in place of `clamd`.

Tried with exav 0.0.5, `clamonacc` 1.4.6 from Debian and Linux 6.12 (arm64).

## Set up

Start the daemon under its own user:

```sh
sudo -u clamav exav --listen /run/clamav/clamd.ctl -d /var/lib/exav
```

Give `clamonacc` a configuration file, here `/etc/exav/clamonacc.conf`:

```ini
LocalSocket /run/clamav/clamd.ctl
OnAccessIncludePath /srv/uploads
OnAccessPrevention yes
OnAccessExcludeUname clamav
OnAccessMaxFileSize 10M
```

Then run it as root, with `--fdpass` so that it hands the daemon the open file:

```sh
sudo clamonacc --foreground --fdpass -c /etc/exav/clamonacc.conf
```

* `OnAccessExcludeUname` names the daemon's user. `clamonacc` does not start
  unless a user or UID is excluded.
* The socket can keep its default mode, `0600`: `clamonacc` runs as root.
* Start the daemon first. `clamonacc` exits when it cannot connect, and nothing
  is watched.
* `clamonacc` comes with ClamAV (the `clamav-daemon` package on Debian). Its
  own daemon, `clamd`, does not need to run.

## What a program sees

| Opened | Result |
|---|---|
| A clean file | Opens. |
| The EICAR test file, alone or in a ZIP | `Operation not permitted`, for reading and for running it. |
| A password-protected ZIP | Opens, unless `--partial-as` says otherwise. |

Files created after `clamonacc` started, in new subdirectories too, are checked
when they are opened. Writing them is not held back.

`clamonacc` prints the file and the signature:

```text
/srv/uploads/eicar.com: Eicar-Test-Signature FOUND
```

With `OnAccessPrevention no`, the file opens and the line is only printed.

## Files exav could not fully examine

A [`PARTIAL` verdict](/scanner/reference/verdicts/) reaches `clamonacc` as an
`ERROR` reply, and by default it **lets the file open**. Choose what to block
with `--partial-as` on the daemon:

```sh
exav --listen /run/clamav/clamd.ctl -d /var/lib/exav \
     --partial-as password-protected=found,unscannable=found,limits-exceeded=found
```

Each category set to `found` is blocked like a detection, under a
`Heuristics.*` name. Leave out the ones your users must be able to open:
`password-protected=found` blocks every encrypted archive and document.

## When the daemon is not answering

| Daemon | Default | With `OnAccessDenyOnError yes` |
|---|---|---|
| Stopped while `clamonacc` runs | Every file opens, infected ones too. | Checked files are refused, clean ones too. |
| Process suspended (`SIGSTOP`) | The open waits (tried for 30 seconds). | Not tried. |

`OnAccessDenyOnError yes` also refuses every file the daemon answers `ERROR`
for, so every `PARTIAL` one. Files over `OnAccessMaxFileSize` still open. When
the daemon is started again, a running `clamonacc` uses it without a restart.

## Size limits

* `OnAccessMaxFileSize`: `clamonacc` does not send a larger file, **and lets it
  open**. At its default, a 6 MB file with the test string at its end opened;
  with `10M` it was refused. Set it to the largest file you want checked.
* `--max-input-bytes` on the daemon (no limit by default): a larger file is
  `PARTIAL` under `limits-exceeded`, so it opens unless `--partial-as` blocks
  it or a detection is found in the part scanned.

## Not tried

`OnAccessMountPath`, `clamonacc` without `--fdpass`, running it as a service,
a TCP socket, and other distributions or kernels.
