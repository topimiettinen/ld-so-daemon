<!-- SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause -->

# Server profiles

The server identifies the client from the systemd unit name and the
SELinux contexts and then loads a profile, a list of files to load.
Profiles are loaded from the first existing of:

1. `/run/ld.so.daemon/UNIT.profile` (generated at install or boot)
2. `/etc/ld.so.daemon/UNIT.profile` (local administrator)
3. `/usr/lib/ld.so.daemon/UNIT.profile` (distribution)

The first found profile wins and the other directories are not
read: it wouldn't make sense to merge the files.

## Profile format

Each line is one command. Blank lines and lines starting with `#`
are ignored; a line with an unrecognized command ends the profile.

- `E ID PATH`: load `PATH` as the executable and call its entry
  point. This must be the last load command.
- `L ID PATH`: load `PATH` as a shared library.

`ID` is a decimal file index in range 0...255 and `PATH` is an
absolute path to a world readable regular file or a symlink.

Protocol version 2, in development, adds a `W ID` directive to make
the writable segments of a loaded file read only after the
relocations, similar to RELRO.

## Generating profiles

`generator.py` emits a profile for a dynamically linked executable,
resolving its `DT_NEEDED` shared libraries with `readelf`:

```sh
python3 generator.py ./builddir/test_1 > myunit.profile
```

The generator is intended to be run when the programs or libraries
are installed or updated, for example from a systemd generator or a
package installation hook.
