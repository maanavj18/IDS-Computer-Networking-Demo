import socket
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
