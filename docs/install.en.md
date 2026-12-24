# Installation

Preparing the servers, running the installer and the first steps after it. The
installer's questions in order: [interactive-deploy.md](interactive-deploy.md)
(in Russian).

Русская версия: [install.md](install.md).

## 1. Prepare the servers

| | Requirement |
|---|---|
| **ENTRY** | a VPS in your country with a public IPv4. The installer runs here |
| **EXIT** | a VPS abroad with a public IPv4 |
| **Standby and third EXIT** | optional: a second and a third VPS abroad at other hosting providers. For the fallback transport, one domain name per EXIT, each with an A record pointing to that server |
| **FRONT** | optional: a VPS with a public IPv4 and a domain whose A record points to it |
| **OS** | clean Ubuntu 24.04 LTS on every server |
| **Access** | to EXIT and FRONT: SSH login as root or as a user with `sudo`, **with a password or with an SSH key** |
| **Time** | 20-40 minutes for ENTRY + EXIT + FRONT; longer with a standby EXIT and the fallback transport, not measured yet |

The installer logs in to EXIT and FRONT once, with a password or with your key,
puts its own management key there and, at the end, disables both root login and
passwords itself. ENTRY needs no password: the installer runs there locally as
root.

<details>
<summary><b>The server only has a key-based user without a password (common with cloud providers)</b></summary>

There is no need to enable password login on the server. This is how release
4.1.0 and newer work; release 4.0.0 and earlier are covered at the end of this
block.

1. Put the private key file you use to log in to this server on ENTRY and close
   it to other users:

   ```bash
   chmod 600 /root/provider-key
   ```

2. When the installer asks for the SSH user, name the user the provider created
   (for example `ubuntu`). Press Enter at the SSH password question and answer
   the next question with the path to the file: `/root/provider-key`.
3. If `sudo` of that user asks for a password, the installer asks you for it
   once and checks it on the server. A user without `sudo` rights will not do.

The installer logs in with that key, adds the management key of the cascade
for the user and works only with it from then on. It neither copies nor
remembers your key; a key with a passphrase is accepted, and the installer asks
for the passphrase. When the installer says the file is no longer needed,
delete it from ENTRY.

Without a file: before the password question the installer shows the
management key of the cascade. If the provider asks for an SSH key when the
server is created, give this key, or append it to `~/.ssh/authorized_keys` of
the user on the server yourself. Then press Enter at both questions. This way
your private key never leaves your computer.

After installation only `kalimera` logs in to the server over SSH, with your
administrator key. The provider's user stays on the server with its `sudo`
rights, but SSH no longer lets it in. The line of the management key stays in
its `~/.ssh/authorized_keys` and has no effect.

**Release 4.0.0 and earlier.** Login with a key and the switch to root through
`sudo` appeared in release 4.1.0. The installer of earlier releases accepts only
a password for the first login and runs only as root. Before installing such a
release, temporarily allow root password login. As your user, run:

```bash
sudo passwd root
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/01-bootstrap.conf
sudo sshd -t && sudo systemctl restart ssh
```

Keep the session open and check `ssh root@IP` with the password from another
computer. After installation, remove the temporary file:

```bash
sudo rm /etc/ssh/sshd_config.d/01-bootstrap.conf && sudo systemctl restart ssh
```

By then the installer's settings already take precedence over this file.

</details>

<details>
<summary><b>Preparing the CDN (FRONT through a CDN only)</b></summary>

1. The A record of the origin domain, for example `example.com`, points to FRONT.
2. CDN resource: HTTPS origin on that domain, Host header and SNI equal to the
   origin domain, caching off, GET allowed.
3. The public CDN domain, for example `cdn.example.com`, is set up in DNS as
   your CDN provider instructs.

</details>

## 2. Run the installer

On ENTRY, as root. A user with `sudo` runs the same command: in release 4.1.0
and newer it continues as root by itself and asks for the `sudo` password if it
is needed; in release 4.0.0 and earlier run `sudo -i` first.

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.1.1/install.sh | bash
```

The command installs the pinned `v4.1.1` release rather than the moving `main`
branch. The installer asks for server addresses and SSH ports, your public SSH
key, the routing mode for Russian traffic, DNS, and whether you want a standby
EXIT, the fallback transport, FRONT, SOCKS5 and Telegram. Enter EXIT and FRONT
addresses as IPv4, not DNS names. Never paste a private key into an answer: your
own key is given as a public key, and to log in to a server with a key you give
the path to the file. Everything you choose is installed in the same run. See
[interactive-deploy.md](interactive-deploy.md) (in Russian).

<details>
<summary><b>Install through Git and review the code first</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v4.1.1 --depth 1 \
  https://github.com/FujitaKinzoku/KalimeraWG.git /root/KalimeraWG
cd /root/KalimeraWG
./deploy
```

</details>

If the installation was interrupted, continue where it stopped:

```bash
cd /root/KalimeraWG && ./deploy --resume
```

## 3. Connect

At the end, the installer shows, once only, the permanent passwords of the
`kalimera` and `root` accounts on each server. Save them in a password manager:
they cannot be shown again, and the `kalimera` password is the one `sudo` asks
for.

The installer has already created the first client under the name you gave it
(`vpn-user` by default). An AmneziaWG config is imported into the AmneziaVPN or
AmneziaWG app or into a KeeneticOS router, a VLESS profile into a client built
on Xray-core.

```bash
vpn-user list              # clients and profile ports
vpn-user export NAME       # a client's configuration
vpn-user phone mobile      # a new client with the mobile/AWG3+ profile
vless-user export initial  # on FRONT: the first VLESS profile
```

Listing clients needs no password. Creating a client and printing a config or
a profile ask for the `kalimera` password: the command says so itself. In
release 4.0.0 and earlier only FRONT commands typed on ENTRY ask for it.

## 4. Verify

On ENTRY, one command verifies the whole cascade: servers, links, DNS and CDN.

```bash
cascade-check
```

Expected summary: `FAIL 0`. On a single server the same is shown by
`awg-health --strict` and `server-audit`.

## 5. Save the recovery key

> [!IMPORTANT]
> Save the recovery key outside the cascade servers: on ENTRY,
> `controller-backup key`. Nobody can open the encrypted copy of the state
> without it, and a lost ENTRY would have to be installed from scratch.

## Another release and earlier versions

`install.sh` installs the release pinned inside it. Another release is selected
with the `KALIMERA_VERSION` variable:

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.1.1/install.sh | KALIMERA_VERSION=v3.12.1 bash
```

Earlier releases stay available under their tags on the
[Releases](https://github.com/FujitaKinzoku/KalimeraWG/releases) page. A running
cascade moves to a new release with the commands from
["Updating and maintenance"](../README.en.md#updating-and-maintenance); read the
release notes first. The order of moving from 4.0.0 to 4.1.0:
[operations.en.md](operations.en.md#moving-from-400-to-410). Moving a running
cascade back to an earlier release has not been verified on real servers.
