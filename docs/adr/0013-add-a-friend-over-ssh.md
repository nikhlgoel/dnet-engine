# ADR-0013: Adding a friend's device from the owner's computer, over the owner's own ssh

**Status**: **Accepted** 2026-12-17 (the owner asked for the friend flow to be made convenient and kept secure, and delegated the design).
**Task**: T233. Builds on ADR-0008 ("Share a server", T188) and ADR-0007 (R4: the web view never touches the pipe).

## 1. The problem

Adding a friend took about ten steps and two terminals' worth of copying: the friend makes a request and sends it; the owner pastes it,
gets a script, opens a terminal, connects to the server, pastes the script, copies what it prints, pastes that into the window,
approves a Windows prompt, and sends the invite back; the friend pastes it and approves a Windows prompt. The terminal part is
the pain: it is slow, easy to get wrong, and not something a person who only wants to share a server should have to do.

The reason a terminal is needed is real and not a design accident: the server's list of devices can only be changed by a program
running as the server's administrator, so *something* has to log in to the server. The owner already has the means: the key file
and the user name they set the server up with.

## 2. Decision

1. **The owner's computer logs in to the server itself, over the computer's own `ssh`, and runs the same script the service
   already makes.** The window asks for the friend's request, the user name and the key file (a list of the key files this computer
   has, and the last choice remembered per server) and has one button. Everything after it is automatic: the script runs, what it
   prints is read, the invite is asked for, and the one Windows approval that always guarded the invite is asked. Result: the
   owner pastes one thing, clicks one button, approves once, and sends one invite back.
2. **The friend's side is unchanged in shape** (make a request, send it, paste the invite back) and its security properties are kept:
   the friend's private key is made on the friend's computer and never leaves it; the owner never holds it; the invite carries a
   fixed placeholder where that key goes. A design where the owner generates the friend's key would be one paste shorter and was
   rejected for that reason: a leaked invite would then be a complete credential.
3. **The manual way stays** ("I would rather do it by hand"): the same script to paste into a terminal, for an owner without
   OpenSSH, a key with a passphrase, or a server that asks for a sudo password.

## 3. What this must not become: a way in

The new code (`dnet-view::ssh_add`, two shell commands `add_device_over_ssh` and `list_ssh_keys`) lets the window cause a login to
the owner's server with the owner's key. The rules that keep that small:

- **The window does not supply the script.** It names a server the service holds and pastes the friend's request; the script is
  asked of the service inside the shell (`prepare_device`). A compromised page therefore cannot run anything of its own choosing on
  the server.
- **The address is the service's.** The host is the stored address of that server (a plain name or IPv4 address; never loopback,
  unspecified, multicast or link-local), not a value from the page. The user name is the usual characters and never starts with a dash.
  The key file is an absolute path to a small file whose first line is a private key header; it is only given to `ssh` as `-i`.
- **No trust on first sight, no prompts.** `BatchMode=yes` (nothing is ever typed for a passphrase or a password),
  `IdentitiesOnly=yes`, `StrictHostKeyChecking=yes` (an unknown or changed fingerprint is refused, with the one command that accepts it),
  every forwarding and agent off, no terminal. The command that runs on the server is one fixed line.
- **Bounded.** 120 seconds, 64 KiB of output, killed on timeout or drop, one run at a time. The system's own `ssh` by full path on
  Windows (the OpenSSH Client the system ships), so nothing on the search path can stand in for it.
- **The result is untrusted.** What the script printed is handed to the existing `FinishDevice`, which checks it against the
  request before an invite exists. The invite is still approved by the owner in a Windows prompt that names the device.

## 4. What is left, said plainly

- A compromised page could still cause **a device of the attacker's choosing to be added to the server's list** (the key is in the
  request text it supplies), because adding happens before the approval, which guards the invite. That device is inert without the
  invite (the carrier passwords and session details), it occupies a place in the list, and the approval prompt for the invite names it;
  but it is a new thing a page can do. The page's own defences (no `{@html}`, no inline style, cleaned text, a capability file that
  names every command) are what stand in front of it. A future step could ask for the approval before the login.
- A device that was added and whose invite was never approved stays on the server's list until it is taken off (the window cannot
  do that yet; `cargo run -p dnet-provision --example device_script -- remove <key>` prints the script).
- The login uses port 22 and the user's own `ssh` configuration; a server on another port is the manual way.
- Passphrase-protected keys do not work (nothing may prompt); a key in the agent also needs `IdentitiesOnly` off and is the manual way.

## 5. Checked

`dnet-view` unit tests (user, host, key file, arguments, failure wording), integration tests with a fake `ssh` (the service's script
reaches it byte for byte, the stored host and the key are used, nothing runs for a foreign server, user or key, a refused request
never starts `ssh`, every kind of failure is a refusal and never a report), the window's tests (one click to the invite, the
approval, the failure wording, a refused user name), and **a live run on the real service and the real fast server**: the friend's
request, the device added over the real `ssh` (the report came back), the invite waiting for approval. That test device was
then removed again with the server's own remove script.
