# SSH second factor

**Last Updated**: 2026-12-20

This page covers the opt-in SSH second factor, which asks for the account
password after the key. The keys themselves are listed in the
[configuration reference](configuration.md#plugin-sections).

## `[ssh]`: a key, then the account password

By default the SSH plugin turns password login off and relies on the key
alone. A key is a file on the client, so whoever copies it can log in. One
directive asks for a second step after the key, the account password, and it
is off unless your own config sets it:

```toml
[ssh.directives]
AuthenticationMethods = "publickey,keyboard-interactive"
```

`publickey,keyboard-interactive:pam` is accepted as well and behaves the same,
since PAM is keyboard-interactive's only device on Linux. Any other value is
refused when the config loads. `publickey,password` in particular would need
`PasswordAuthentication yes`, which the baseline holds at `no`, so `sshd -t`
would reject the result.

With it set, the plugin manages three settings together and writes them to its
own drop-in, `/etc/ssh/sshd_config.d/00-hardener.conf`, which sshd reads before
every drop-in the tested distributions ship (Arch switches
keyboard-interactive off in `99-archlinux.conf`, and a value in the main file
would lose to it):

| Setting | Value | Why |
|---|---|---|
| `AuthenticationMethods` | the value above | The key first. sshd offers the password prompt only after the key succeeds, so nobody without the key can guess at the password or run up its failure count. |
| `KbdInteractiveAuthentication` | `yes` | The method that carries the prompt. It is a second factor here, so the usual `no` does not apply. |
| `UsePAM` | `yes` | PAM asks the question. `UsePAM no` passes `sshd -t` and then refuses every login after the key. |

`PasswordAuthentication` stays at `no`. A host whose own drop-in already asks
for at least as much, `publickey,publickey,keyboard-interactive` for example,
keeps its list, and only the two companion settings are written.

The drop-in wins only where the main file's `Include` of `sshd_config.d` sits
above its global lines, which is where the other six tested distributions put it.
Gentoo puts it at the foot of `/etc/ssh/sshd_config`, so a line in the main file
is read before every drop-in, this one included. A normal apply there writes
`KbdInteractiveAuthentication no` in place of the commented default, above that
`Include`, so with the second factor on, the apply switches that line to `yes`
as well and says so, and switches it back to `no` when you turn the second
factor off. A `UsePAM no` or an `AuthenticationMethods` line of your own above
the `Include` is left alone, and the apply refuses the second factor, saying
which setting kept it out (check 1 below).

`scan` reports a host that does not enforce this as
`ssh-authenticationmethods` (High), naming what is in force instead, and maps
it to NIST SP 800-53 IA-2(1) and IA-2(2). Those two controls are not declared
as covered, because a host that never opted in would otherwise pass them on
the strength of a check that did not run. `apply --dry-run` lists those of
the three settings the host does not already have. It runs the checks below
that the files alone can answer, and says that the account check, the fifth,
runs only in the apply. A dry run that exits 0 can therefore be followed by an
apply that leaves the second factor out for an account it names.

**What `apply` checks before it writes.** `sshd -t` checks only the global
lists, and only whether the methods they name are switched on, so it cannot
see most of the ways this change locks people out. `apply` stages the
candidate and reads it the way sshd will run it (`sshd -T`), globally and then
for each account, before anything is written. It stages the same apply without
the second factor beside it and compares the two, so an account that loses its
way in to the rest of the hardening (password login switched off, say) is not
blamed on the second factor. If a check fails, the second factor is left out,
the rest of the SSH hardening still goes ahead, and the run ends unsuccessful
with the reason:

1. Globally, the candidate has to ask for the key and then the password, with
   `KbdInteractiveAuthentication yes` and `UsePAM yes` in force. The fragment is
   read before every file the distributions ship, but not before a line above
   the main file's `Include`, which sshd reads first, nor before a drop-in whose
   name sorts ahead of `00-hardener.conf`. A `UsePAM no` there passes `sshd -t`
   and then turns every login away after the key. A main file that does not
   include `sshd_config.d` at all never reads the fragment, and is refused
   saying so.
2. The PAM service sshd uses has to reach `pam_unix` (or `pam_sss`), following
   `include`, `substack` and `@include` through `/etc/pam.d`, then
   `/usr/lib/pam.d` and `/usr/etc/pam.d`. That service is `sshd` unless
   `PAMServiceName` (OpenSSH 10.0 and later) names another, globally or in a
   `Match` block, and each one in use is checked. It shows the stack can ask
   for the account password, not that nothing else answers first.
3. Nothing may let accounts in without a key file the account check below can
   read: `AuthorizedKeysCommand` (LDAP, opkssh and the like), user certificates
   under `TrustedUserCAKeys`, trusted hosts under `HostbasedAuthentication`, or
   Kerberos tickets under `GSSAPIAuthentication` where `/etc/krb5.keytab`
   exists. The check cannot see who logs in that way, and the policy turns
   every one of them away unless they also hold a key and a password, so the
   apply refuses until an exception names those settings (see below). Fedora
   and Rocky switch `GSSAPIAuthentication` on in `50-redhat.conf`; without a
   keytab nobody can log in with a ticket, so there it is only a note. Arch's
   systemd package installs `sshd_config.d/20-systemd-userdb.conf`, which sets
   `AuthorizedKeysCommand /usr/bin/userdbctl ssh-authorized-keys %u`, so a
   default Arch install is refused here until the exception names
   `AuthorizedKeysCommand` (measured with systemd 262 on 2026-12-15).
4. Over `--ssh`, the account the apply connected as has to keep a way in on its
   key alone, if it has one today, because this tool's remote mode cannot answer
   a prompt. Root under `PermitRootLogin prohibit-password` never passes a
   keyboard-interactive step (sshd refuses root every method but `publickey`,
   `hostbased` and `gssapi-with-mic` there), so a remote root apply needs the
   `Match` block below. Otherwise run the first apply from a session on the host
   itself.
5. Every account that logs in over SSH has to keep a way in. That is every
   account with a key file sshd reads (one `AuthorizedKeysFile` names), whatever
   its login shell: sshd lets a `nologin` or `false` account authenticate, which
   is how SFTP-only and tunnel-only accounts work, and the password step locks
   them out like any other. It is also every account with a usable password
   that the apply without the second factor would still let in on that password
   alone, which happens wherever an exception keeps `PasswordAuthentication yes`.
   Each account is read with `sshd -T -C user=...,host=...,addr=...` from two
   addresses: the session's client address over `--ssh` or `127.0.0.1` locally,
   and `203.0.113.254`, a documentation address (RFC 5737) no real `Match`
   block names, so an exemption scoped to loopback or to the controller cannot
   hide a lockout for logins from anywhere else. Every list naming a method
   that is switched off for the account (a `Match` block setting
   `KbdInteractiveAuthentication no`, for example) is dropped, as sshd drops
   it. What is left has to let the account in from both addresses on its key
   alone, or on its key and a password `pam_unix` will accept. A locked (`!`),
   disabled (`*`) or empty hash does not count, and root's password counts only
   under `PermitRootLogin yes`, which this tool never writes. The account an
   apply over `--ssh` runs as needs only the session's address: the `Match`
   block below keeps it to that address on purpose, so losing the others is a
   note rather than a refusal.
6. No login may finish on a password alone where the apply without the second
   factor would not let it. Switching keyboard-interactive on for every
   connection wakes a `Match` list that names it without a key in front, such
   as `AuthenticationMethods publickey keyboard-interactive` (two lists, one of
   them the password alone), which sshd had been dropping. The apply refuses
   any such block it finds in the files, whichever addresses or users it
   matches, and any probe above that meets one.

When it goes ahead, the run names every account that will now be asked for its
password after the key. Anything that logs in as one of them with a key alone,
a backup job, git, rsync or Ansible, stops working unless a `Match` block keeps
it on its key.

To accept losing SSH access for the accounts the fifth check names, write an
exception whose `value` lists exactly those accounts, sorted and
comma-separated, as the refusal prints them. A new account in that list makes
it stop matching:

```toml
[ssh.exceptions."second-factor-lockout"]
value = "deploy,git"
allowed = true
reason = "Key-only service accounts; CI now deploys from the console host"
approved_by = "Security Team"
```

To accept that the third check cannot see who logs in through
`AuthorizedKeysCommand`, `TrustedUserCAKeys`, `HostbasedAuthentication` or
`GSSAPIAuthentication`, name the settings in force, in the same form, for
example `value = "GSSAPIAuthentication,TrustedUserCAKeys"`:

```toml
[ssh.exceptions."second-factor-unlisted-keys"]
value = "TrustedUserCAKeys"
allowed = true
reason = "Certificates are issued to administrators, who all have passwords"
approved_by = "Security Team"
```

**Keeping an automation key on its key alone.** A `Match` block overrides the
global list for the connections it matches, whichever file it sits in: sshd
reads the configuration a second time for each connection with only the
matching `Match` blocks active, and lays what they set over the global values.
To keep this tool's remote mode, or a CI deploy key, working from one address,
add a block of your own:

```
# /etc/ssh/sshd_config.d/50-automation.conf
Match User root Address 192.0.2.10
    AuthenticationMethods publickey
    PermitRootLogin prohibit-password
```

The `PermitRootLogin` line matters wherever the hardener also runs on the host
itself. A local apply sets `PermitRootLogin no`, and a `Match` block that
changes only `AuthenticationMethods` does not let root back in. Set inside the
block, `prohibit-password` lets root in on its key from that one address while
every other address stays at `no`.

Narrow it as far as you can: one account, one address, and ideally a key
restricted with `from=` and `restrict` in `authorized_keys`. Use an address
that does not move, a VPN or a jump host rather than a laptop's changing one.
That identity no longer has a second factor, which is the trade being made.
Check the result with `sshd -T -C user=root,host=192.0.2.10,addr=192.0.2.10 |
grep -E 'authenticationmethods|permitrootlogin'` before restarting sshd.

A block tied to one address satisfies the fifth check only for the account an
apply over `--ssh` runs as. Any other account, a deploy key's for example, is
also read as a login from `203.0.113.254`, where the block does not apply, and
the apply refuses for it. Name that account in the `second-factor-lockout`
exception as well: the block then keeps it on its key from the one address,
and the exception records that it is turned away from every other.

**A second factor of your own inside a `Match` block.** This plugin holds the
global `KbdInteractiveAuthentication` at `no` whenever the opt-in is off, and
it reads the global scope only. A `Match` block of your own that asks some
users for `AuthenticationMethods publickey,keyboard-interactive` therefore has
to set `KbdInteractiveAuthentication yes` inside the same block. Without it
sshd drops the list as naming a switched-off method and turns those users away
at login with "no authentication methods enabled", and `sshd -t` passes,
because it checks the global lists only. Check each such user with
`sshd -T -C user=...,host=...,addr=...` before restarting sshd.

The reverse holds once the opt-in is on, because it switches
keyboard-interactive on for every connection. A `Match` list that names
`keyboard-interactive` without `publickey` in front of it, or a `Match` block
with `AuthenticationMethods any`, then lets the password alone finish a login,
and the apply refuses the second factor naming the block (check 6 above). Put
`publickey` first in that list, or set `KbdInteractiveAuthentication no` inside
the block.

**Turning it off again.** Remove the directive and run `apply`: the three
settings leave the fragment, and `KbdInteractiveAuthentication` falls back to
the plugin's usual `no`. Rolling back the checkpoint of the apply that added
them does the same.

**Other things that change.** With a password step, PAM's authentication
stack now runs for SSH logins: `pam_faillock` counts wrong passwords typed after
the key, and pam_unix checks the password hash on every such login, so the cost
the hash was made with is paid each time someone logs in over SSH. Password
ageing is not new. Under `UsePAM yes`, sshd already runs PAM's account check
after every login, a key-only one included, and an aged password forces a
change there: on a terminal sshd runs `passwd`, and without one the login ends
with "Password change required but no TTY available". With the password step,
the change is asked for inside the prompt instead. sshd's `MaxAuthTries` (3
here) counts each wrong password; before OpenSSH 10.6 every key the client
offers and the server rejects counts too, so a client offering several keys can
run out of tries before it reaches the password. Pin the key with
`IdentityFile` and `IdentitiesOnly yes` in `~/.ssh/config`.

**What the checks do not see.** Accounts that `/etc/passwd` does not list, such
as directory (SSSD or LDAP) accounts keeping their keys in their home
directory; a `Match` block that exempts an account from an address other than
the two the checks log in from, which the lockout check counts as locked out
(and a local apply cannot tell apart from a lost account, so it needs the
exception); `GSSAPIAuthentication` or `HostbasedAuthentication` switched on
inside a `Match` block only, and a Kerberos keytab kept somewhere other than
`/etc/krb5.keytab`; an `AuthorizedKeysFile` set inside a `Match` block (the
global one is read); an `Include` of the drop-in directory from inside another
included file; and which PAM module answers first where the stack reaches more
than one. The checks run `sshd -T` and read `/etc/shadow`, which only root can
do, and the remote executor elevates file writes alone, so a remote apply needs
a root session.
