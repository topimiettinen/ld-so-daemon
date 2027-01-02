#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later OR BSD-3-Clause
# Co-Developed: Vibe + GLM (Mistral AI)
"""End-to-end test: start the server, run the client and check its output."""

import subprocess
import sys
import time

TIMEOUT = 60


def main():
    """Run the end-to-end demo test."""
    server_path, client_path = sys.argv[1], sys.argv[2]
    reloc_test = len(sys.argv) > 3 and sys.argv[3] == 'reloc'

    with subprocess.Popen([server_path]) as server:
        try:
            deadline = time.monotonic() + TIMEOUT
            output = None
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    sys.exit(f'Server exited early with code {server.returncode}')

                try:
                    result = subprocess.run([client_path],
                                            capture_output=True,
                                            timeout=TIMEOUT,
                                            check=False)
                except subprocess.TimeoutExpired:
                    break

                if result.stdout:
                    output = result.stdout
                    break

                # The server may not have started listening yet
                time.sleep(0.2)

            expected = (b'copy relocations, TLS and constructors worked!'
                        if reloc_test else b'Hello World from ld-so-daemon!')
            if output is None or expected not in output:
                sys.exit('Client did not produce the expected output')

            text = output.decode('utf-8', 'replace')
            if not reloc_test:
                if b'[v2] Versioned symbol call worked!' not in output:
                    sys.exit('Versioned symbol call did not produce expected output')

                relocated_maps = [line for line in text.splitlines()
                                  if '/memfd:ld-so-server relocations' in line]
                if not any(' r--p ' in line for line in relocated_maps):
                    sys.exit('No read-only RELRO mapping found')
                if not any(' rw-p ' in line for line in relocated_maps):
                    sys.exit('No runtime writable mapping found')

            print(text)
        finally:
            server.terminate()
            try:
                server.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                server.kill()

    sys.exit(0)


if __name__ == '__main__':
    main()
