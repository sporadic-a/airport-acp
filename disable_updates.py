#!/usr/bin/env python3
"""Turn off firmware update checks on an AirPort, then reboot it.  Usage: disable_updates.py HOST [PASSWORD]"""
import getpass
import sys

import acp3


def main(argv):
    host = argv[0]
    password = argv[1] if len(argv) > 1 else getpass.getpass()
    acp3.setprop(host, password, "SUEn", "false")
    acp3.reboot(host, password)


if __name__ == "__main__":
    main(sys.argv[1:])
