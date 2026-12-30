Sentinel-AI: add a Windows computer

Tested so far: the package and the connection check, on one PC. A full installation on a second computer is not tested yet.

1. Copy the zip to the computer and unpack it. The Sentinel-AI computer must be on, in the same network.
2. Open PowerShell as Administrator in the unpacked folder.
3. Check the connection first (changes nothing):
     powershell -ExecutionPolicy Bypass -File .\install_endpoint.ps1 -TestOnly
   If the Sentinel-AI computer is not found, add its network address here and in step 4 ("ipconfig" there shows it):
     -Address 192.168.1.20
4. Install:
     powershell -ExecutionPolicy Bypass -File .\install_endpoint.ps1

What it does: sends the Windows logs, encrypted, to the Sentinel-AI computer (port 5044). With -Address it also adds one line
to the hosts file. Some networks (guest or campus Wi-Fi) keep devices apart; use another network then.
Only install it on computers you are allowed to monitor. The logs contain user names and the commands that were run.

Remove:  powershell -ExecutionPolicy Bypass -File .\install_endpoint.ps1 -Uninstall
