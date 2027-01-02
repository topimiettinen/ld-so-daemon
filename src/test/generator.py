#!/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
"""Process ELF executable and produce output suitable for ld-so-daemon profile."""

import argparse
import os
import re

#  Tag        Type                         Name/Value
# 0x0000000000000001 (NEEDED)             Shared library: [libtest_1_lib.so]
# 0x000000000000001d (RUNPATH)            Library runpath: [$ORIGIN/]
DSO_RE = re.compile(r"^\s*0x[0-9a-f]+\s+\(\S*\)\s+Shared library: \[(.*)\]$")
RUNPATH_RE = re.compile(r"^\s*0x[0-9a-f]+\s+\(\S*\)\s+Library runpath: \[(.*)\]$")


def main():
    """Parse ELF dynamic section and print ld-so-daemon profile lines."""
    parser = argparse.ArgumentParser(
        description='Process ELF executable and produce output suitable for '
                    'ld-so-daemon profile.')
    parser.add_argument('file')
    args = parser.parse_args()

    file_id = 0
    runpaths = []
    ld_library_path = os.getenv('LD_LIBRARY_PATH')
    if ld_library_path:
        runpaths = ld_library_path.split(':')

    f = os.popen(f"readelf --dynamic --wide {args.file}", mode='r', buffering=-1)
    libs = []
    while True:
        header = f.readline()
        if header:
            match = DSO_RE.match(header)
            if match:
                name = match.group(1)
                libs.append(name)
            else:
                match = RUNPATH_RE.match(header)
                if match:
                    runpaths.append(match.group(1))
        else:
            break
    f.close()

    for lib in libs:
        for runpath in runpaths:
            if runpath == '$ORIGIN/':
                runpath = os.path.dirname(args.file)
            path = runpath + '/' + lib
            if os.access(path, os.R_OK):
                # load Library
                print("L", file_id, path)
                file_id += 1
                break

    # load Executable
    print("E", file_id, args.file)


if __name__ == '__main__':
    main()
