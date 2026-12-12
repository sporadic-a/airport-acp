#!/usr/bin/env python3
"""Enable SSH on an AirPort, then reboot it.  Usage: enable_ssh.py HOST [PASSWORD]"""
import getpass
import sys

import acp3


def main(argv):
    host = argv[0]
    password = argv[1] if len(argv) > 1 else getpass.getpass()
    acp3.setprop(host, password, "dbug", "0x3000")
    acp3.reboot(host, password)


if __name__ == "__main__":
    main(sys.argv[1:])
