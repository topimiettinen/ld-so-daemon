#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
"""Verify IFUNC relocations are deferred instead of written incorrectly."""

import subprocess
import sys
import time

TIMEOUT = 10
EXPECTED = b'Deferred 2 IFUNC relocations require client-side resolution'


def main():
    """Run the client and check the server's deferred-IFUNC diagnostic."""
    server_path, client_path = sys.argv[1], sys.argv[2]
    result = None

    with subprocess.Popen([server_path], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as server:
        try:
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    break

                try:
                    result = subprocess.run([client_path],
                                            capture_output=True,
                                            timeout=2,
                                            check=False)
                except subprocess.TimeoutExpired:
                    break

                if b"Can't connect to ld-so-daemon" in result.stderr:
                    time.sleep(0.1)
                    continue
                break
        finally:
            server.terminate()
            try:
                _, stderr = server.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                _, stderr = server.communicate()

    if result is None or result.returncode == 0 or result.stdout:
        sys.exit(f'Unexpected client result: {result}; server: {stderr!r}')
    if EXPECTED not in stderr:
        sys.exit(f'Missing deferred-IFUNC diagnostic: {stderr!r}')
    if b'Unresolved symbol' in stderr:
        sys.exit(f'Unexpected symbol resolution failure: {stderr!r}')

    print(stderr.decode('utf-8', 'replace'))


if __name__ == '__main__':
    main()
