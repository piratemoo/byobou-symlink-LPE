## Summary

Byobu’s `postinst` maintainer script contains a conditional symlink-following and time-of-check/time-of-use vulnerability that can result in local privilege escalation. When GNU Screen is installed, an unprivileged local user can create a Byobu-specific directory beneath Screen’s mode-1777 `/run/screen` directory and place a `reload-required` symlink pointing to `/usr/bin/py3compile`.

During a separate privileged Byobu configuration, reinstallation, or update, the script follows the symlink and can transfer ownership of `/usr/bin/py3compile` to the unprivileged user. Because the same script later invokes `py3compile` as root, the attacker can replace it during the resulting timing window and obtain arbitrary code execution with root privileges.

The attacker cannot trigger the required privileged package operation in the tested default Ubuntu configuration. Exploitation therefore depends on an administrator or automated package-management process running the Byobu operation while the attacker-controlled path is staged.

## Details

The vulnerable `byobu.postinst` logic operates on a predictable `reload-required` path beneath a Byobu directory in `/run/screen`. Because GNU Screen’s parent directory is mode `1777`, an unprivileged user can create the expected directory structure and control the `reload-required` pathname.

If the attacker makes `reload-required` a symbolic link to `/usr/bin/py3compile`, a later root-run Byobu maintainer script follows that link through `touch`, `chown --reference`, and `chmod 700`. The `chown --reference` operation copies ownership from the attacker-controlled directory to the symlink target, leaving `/usr/bin/py3compile` owned and writable by the attacker.

The script subsequently executes `py3compile` with root privileges. If the attacker replaces the helper after ownership is transferred but before that invocation, attacker-controlled code is executed as root.

Exploitation requires all of the following conditions:

- GNU Screen is installed.
- The unprivileged attacker creates the required directory and symlink beneath `/run/screen`.
- The attacker-controlled path remains in place.
- A separate privileged Byobu configuration, reinstallation, or update occurs during the staged window.
- The attacker replaces `py3compile` before the maintainer script invokes it.

This is therefore a conditional package-maintenance LPE, not an attacker-self-triggered package update.
