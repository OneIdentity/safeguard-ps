"""Execute a harmless target command through an SPP-initialized lab SSH session."""

import json
import re
import socket
import sys
import time
from urllib.parse import unquote, urlsplit

import paramiko


# Shells may emit a bare carriage return (e.g. bracketed-paste reset) before command output.
MARKER = re.compile(r"(?m)(?:^|\r)sgps-session-ok\r*$")
transport = None
phase = "connect"
try:
    connection = urlsplit(json.load(sys.stdin)["ConnectionUri"])
    if connection.scheme != "ssh" or not connection.hostname or not connection.username:
        raise ValueError("Expected an SSH connection URI")
    sock = socket.create_connection((connection.hostname, connection.port or 22), timeout=15)
    transport = paramiko.Transport(sock)
    # Disposable lab connections only; the SPS host key is neither verified nor persisted.
    transport.start_client(timeout=15)
    phase = "authenticate"
    # The SPP ticket in the username is the credential; SPS expects "none" authentication.
    # Offering a password first leaves SPS in a partial-authentication state that drops the session.
    transport.auth_none(unquote(connection.username))
    if not transport.is_authenticated():
        raise RuntimeError("SPS did not accept ticket authentication")
    phase = "shell"
    channel = transport.open_session(timeout=30)
    channel.get_pty()
    channel.invoke_shell()
    channel.settimeout(15)
    # A PTY shell exercises the supported session path. The echoed command is not the marker.
    channel.send("printf 'sgps-%s-ok\\n' session; exit\n")
    phase = "marker"
    output = ""
    deadline = time.monotonic() + 20
    while not MARKER.search(output):
        if time.monotonic() >= deadline:
            raise TimeoutError("Target marker timed out")
        chunk = channel.recv(4096)
        if not chunk:
            raise RuntimeError("Target marker was not returned")
        output = (output + chunk.decode("utf-8", errors="replace"))[-16384:]
        output = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", output)
    channel.close()
    print("sgps-session-ok")
except Exception as error:
    # Exception messages can contain the ticket-bearing username.
    print(f"SSH validation failed during {phase}: {type(error).__name__}", file=sys.stderr)
    sys.exit(1)
finally:
    if transport is not None:
        transport.close()
