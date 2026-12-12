# airport-acp

A small Python 3 client for the ACP protocol that Apple AirPort base stations
and Time Capsules use for configuration. It can set a property and reboot the
device. That is enough to turn on SSH or turn off firmware update checks.

It needs only the Python standard library and has no dependencies. It is a
port of the parts of [node-acp](https://www.npmjs.com/package/node-acp) that
these scripts need.

## Installing

You can use it straight from this folder, or install the `acp3` package and
`acp3` command with pip:

```
pip install /src/airport-acp
```

After that, `import acp3` works from any folder, and `acp3 --host ... setprop
...` works like `python3 -m acp3`. The `enable_ssh.py` and `disable_updates.py`
scripts are not installed; run them from this folder.

## Usage

Turn on SSH on the device, then reboot it:

```
./enable_ssh.py 10.0.1.1 PASSWORD
```

Turn off firmware update checks, then reboot:

```
./disable_updates.py 10.0.1.1 PASSWORD
```

If you leave out the password, the script asks for it. That keeps it out of
your shell history.

To read or set another property, or to reboot without changing anything, run
the `acp3` package directly:

```
python3 -m acp3 --host 10.0.1.1 --password PASSWORD getprop syNm
python3 -m acp3 --host 10.0.1.1 --password PASSWORD setprop dbug 0x3000
python3 -m acp3 --host 10.0.1.1 --password PASSWORD reboot
```

`getprop` prints the value as text if it is printable, and otherwise as hex
(for example `0x00003000`). It does not know each property's type.

The device listens on TCP port 5009.

These devices offer only an old SSH host key type that current OpenSSH turns
off by default. To connect once SSH is on, log in as `root` with the device's
admin password:

```
ssh -o HostKeyAlgorithms=+ssh-rsa root@HOST
```

## Properties

`acp3` encodes each property as a 4-byte number, except the ones listed in
`BOOL_PROPS` (currently only `SUEn`), which are sent as one byte.

| Property | Value      | Effect                                  |
|----------|------------|-----------------------------------------|
| `dbug`   | `0x3000`   | Turns on SSH (takes effect on reboot)   |
| `SUEn`   | `false`    | Turns off automatic firmware checks     |
| `acRB`   | `0`        | Reboots the device (used by `reboot`)   |

## How it works

Each command opens one connection and does the following:

1. **Logs in with SRP** as user `admin`. The device and the client each prove
   they know the password without sending it.
2. **Encrypts the rest of the session** with AES-128-CTR, using keys derived
   from the login.
3. **Sends one set-property message** and checks the device's reply.

The login messages use Apple's compact binary plist format ("CFL binary"),
which `acp3` encodes and decodes for the few types the login needs.

Python's standard library has no AES, so `acp3` includes a small
pure-Python AES-128. It is slow, but these messages are only a few hundred
bytes.

## Tests

```
python3 -m unittest
```

- `tests/test_acp3.py` checks the protocol pieces against reference values from
  node-acp, stored in `tests/test_acp3_golden.json`. These cover the SRP login values,
  the CFL encoding and the encrypted byte streams. It also checks AES against
  the FIPS-197 test vector, and runs complete sessions against a fake device.
  To regenerate `tests/test_acp3_golden.json`, run `tools/make_golden.js` with Node, giving it the path to
  a node-acp install (by default the one in `/src/airport-connect`):

  ```
  node tools/make_golden.js [path/to/node-acp] > tests/test_acp3_golden.json
  ```

  The inputs are fixed, so the output is the same on every run.
- `tests/test_scripts.py` checks that the two scripts send the right commands in the
  right order.

## Status

- Byte-for-byte checks against node-acp's own code (via the reference values)
  all pass.
- `acp3` has logged in, set properties and read properties against node-acp's
  ACP server.
- It has **not yet been run against a real AirPort.**
