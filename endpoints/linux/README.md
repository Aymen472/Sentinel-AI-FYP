# Add a Linux computer to Sentinel-AI

**Tested so far: the package and the connection check, on one PC. A full installation on a second computer is not tested yet.**

Written for Ubuntu, Debian, Kali, Fedora and RHEL with systemd (64-bit Intel/AMD or ARM). Install it only on computers you are allowed to monitor.

1. Keep the Sentinel-AI computer on, with both computers in the same network.
2. Copy `sentinel-linux-endpoint.tar.gz` to the Linux computer (USB stick or `scp`).
3. Open a terminal in that folder and unpack it:

       tar xzf sentinel-linux-endpoint.tar.gz
       cd sentinel-linux-endpoint

4. Check the connection. This changes nothing:

       ./install.sh --test

   If it does not find the Sentinel-AI computer, add its address (`ipconfig` there shows it) here and in step 5:
   `--server 192.168.1.20`

5. Install:

       sudo ./install.sh

6. Wait 2 to 3 minutes. The computer appears on the dashboard under Endpoints.

## Quick test

    ssh wrong-user@localhost     # type any wrong password; needs an SSH server on that computer
    sudo ls /root                # a normal administrator command

## What is sent

- Logins, failed logins, sudo and account changes
- Warnings and errors of the system
- Commands run by logged-in people, and changes to accounts, sudo and SSH settings (through auditd)

Everything goes encrypted to the Sentinel-AI computer on port 5044. The Windows insider rules do not read Linux logs. The logs contain user names and commands.

## If it does not work

- `--test` fails: check the address with `--server`. The server name in its certificate is always checked as well.
- Some Wi-Fi networks keep devices apart ("AP isolation", guest or campus Wi-Fi). Use another network.
- Filebeat messages: `journalctl -u filebeat`

Remove: `sudo ./install.sh --remove`
