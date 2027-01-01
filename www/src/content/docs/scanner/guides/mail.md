---
title: Mail servers
description: Scan mail with Rspamd's antivirus module and the exav daemon, with Postfix in front.
---

[Rspamd](https://rspamd.com)'s antivirus module speaks the `clamd` protocol, so
it uses the exav daemon as it would use ClamAV. Postfix, or another server that
filters through Rspamd, needs no knowledge of exav.

Tried with exav 0.0.5, Rspamd 4.3.5-dev (official container image) and Postfix
3.10.13 (Debian 13), over a Unix socket.

## The daemon

Rspamd runs as its own user (`_rspamd`), which the default socket mode, `0600`,
shuts out. Open the socket to a group and put `_rspamd` in it:

```sh
exav --listen 'clamd:///run/exav/exav.sock?mode=660' -d /var/lib/exav \
     --partial-as password-protected=found
```

## Rspamd

`/etc/rspamd/local.d/antivirus.conf`:

```ini
exav {
  type = "clamav";
  servers = "/run/exav/exav.sock";
  symbol = "EXAV_VIRUS";
  action = "reject";
  scan_mime_parts = false;
}
```

`scan_mime_parts = false` sends each whole message, and exav decodes it. With
`true`, Rspamd's default, attachments are sent one by one and a message without
any is not sent.

By default Rspamd **delivers** a message the scanner gave no verdict on. To have
the sender try again later, add `/etc/rspamd/local.d/force_actions.conf`:

```ini
rules {
  EXAV_FAILED {
    action = "soft reject";
    expression = "EXAV_VIRUS_FAIL";
    message = "Virus scan failed, try again later";
  }
}
```

Check the setup with a message carrying the
[EICAR test file](https://www.eicar.org/):

```sh
rspamc message.eml    # EXAV_VIRUS (0.00)[Eicar-Test-Signature], Action: reject
```

Rspamd may skip the virus scan once its other rules already reject a message.
`rspamc -p message.eml` runs all of them.

## Postfix

In `main.cf`, send mail through Rspamd's milter port:

```ini
smtpd_milters = inet:127.0.0.1:11332
milter_default_action = tempfail
```

`milter_default_action` applies when Rspamd itself is down: `tempfail` takes no
mail, `accept` delivers it unscanned. It does not cover a stopped exav daemon,
where Rspamd still answers: that is what `force_actions.conf` is for.

## What the sender sees

With the settings above:

| Message | SMTP answer |
|---|---|
| Clean | `250`, delivered |
| Test virus attached | `554 5.7.1 exav: virus found: "Eicar-Test-Signature"` |
| Encrypted ZIP attached | `554 5.7.1 exav: virus found: "File is encrypted: Heuristics.Encrypted.Zip"` |
| Over a size limit of exav | `451 4.7.1 Virus scan failed, try again later` |
| exav stopped | `451 4.7.1 Virus scan failed, try again later` |

Without `force_actions.conf`, a message with the test virus sent while exav was
stopped was delivered.

## Messages exav could not fully examine

What Rspamd does with each [`PARTIAL` verdict](/scanner/reference/verdicts/)
depends on [`--partial-as`](/scanner/reference/verdicts/#on-the-clamd-wire):

| Category | Left `partial` | `=found` | `=ok` |
|---|---|---|---|
| `password-protected` | `EXAV_VIRUS_FAIL` | `EXAV_VIRUS_ENCRYPTED`, rejected | delivered |
| `unscannable` | `EXAV_VIRUS_FAIL` | rejected as `Heuristics.Exav.Unscannable` | not tried |
| `limits-exceeded` | `EXAV_VIRUS_FAIL` | `EXAV_VIRUS_FAIL` too: Rspamd reads `Heuristics.Limits.Exceeded` as a failed scan | not tried |

`EXAV_VIRUS_FAIL` adds no score. With `force_actions.conf` it defers the
message, and a message that fails every time is returned to its sender once
their server stops retrying. So:

* Choose `password-protected=found` to reject encrypted attachments, or `=ok` to
  accept them. Left `partial`, they are deferred and then returned.
* Set `unscannable=found` to reject damaged or unsupported content at once
  instead of deferring it.
* Keep exav's size limits above the largest message you accept.

## Size limits

* Postfix `message_size_limit`: 10240000 bytes by default.
* exav `--max-input-bytes`: no limit by default.
* Rspamd `max_size` (in `antivirus.conf`): a larger message is not sent to the
  scanner, and no symbol says so. Keep it above `message_size_limit`. It took
  effect with Redis configured; without Redis the message was sent anyway.

## Not tried

Rspamd over ICAP or TCP, Exim, Amavis, `clamav-milter`, and mail submitted on
the server with `sendmail`.
