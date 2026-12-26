"""The plant network: seven devices on one virtual switch inside the container. The container itself has no network."""
import subprocess

SWITCH = "lab0"
DEVICES = {
    "plc1": ("10.77.0.11", "Water tank controller"),
    "plc2": ("10.77.0.12", "Chlorine controller"),
    "hmi": ("10.77.0.20", "Operator station"),
    "server": ("10.77.0.30", "Plant server"),
    "office": ("10.77.0.40", "Office computer"),
    "laptop": ("10.77.0.50", "Service laptop (joins later)"),
    "intruder": ("10.77.0.66", "Intruder"),
}
NAMES = {ip: name for name, (ip, _) in DEVICES.items()}


def card(name):
    return "02:77:00:00:00:%02x" % int(DEVICES[name][0].rsplit(".", 1)[1])


def run(*cmd):
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def inside(name, *cmd):
    """The command that starts `cmd` as a program of one device."""
    return ["ip", "netns", "exec", name, *cmd]


def build():
    run("ip", "link", "add", SWITCH, "type", "bridge", "mcast_snooping", "0")
    run("ip", "link", "set", SWITCH, "up", "promisc", "on")  # the switch copies every packet to its own port, like a mirror port
    for name, (ip, _) in DEVICES.items():
        run("ip", "netns", "add", name)
        run("ip", "link", "add", "v-" + name, "type", "veth", "peer", "name", "eth0", "netns", name)
        run("ip", "link", "set", "v-" + name, "master", SWITCH, "up")
        run("ip", "-n", name, "link", "set", "lo", "up")
        run("ip", "-n", name, "link", "set", "eth0", "address", card(name))
        run("ip", "-n", name, "addr", "add", ip + "/24", "dev", "eth0")
        run("ip", "-n", name, "link", "set", "eth0", "up")
