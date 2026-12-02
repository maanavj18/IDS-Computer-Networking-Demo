import selectors
import socket
import sys
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager

from demo_config import HOST, PORT_MAP


@contextmanager
def open_listeners() -> Iterator[list[socket.socket]]:
    """Listen on all demo ports and close the sockets on exit."""
    with ExitStack() as stack:
        listeners = []
        for port in PORT_MAP.values():
            try:
                listener = stack.enter_context(
                    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                )
                listener.bind((HOST, port))
                listener.listen()
            except OSError as error:
                raise OSError(f"Could not listen on {HOST}:{port}: {error}") from error
            listeners.append(listener)

        yield listeners


def serve() -> None:
    with open_listeners() as listeners, selectors.DefaultSelector() as selector:
        for listener in listeners:
            selector.register(listener, selectors.EVENT_READ)

        ports = ", ".join(str(port) for port in PORT_MAP.values())
        started_at = time.monotonic()
        print(f"Listening on {HOST} (TCP ports {ports})", flush=True)

        while True:
            # Return to Python regularly so Ctrl+C is handled during idle periods.
            for key, _ in selector.select(timeout=0.5):
                connection, (peer_host, _) = key.fileobj.accept()
                with connection:
                    local_host, local_port = connection.getsockname()
                    elapsed = int(time.monotonic() - started_at)
                print(
                    f"t={elapsed:02d}s  {peer_host} -> {local_host}  port={local_port}",
                    flush=True,
                )


if __name__ == "__main__":
    try:
        serve()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    except OSError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1)
