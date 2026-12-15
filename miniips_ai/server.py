"""Serve a single verified B5 LightGBM bundle over a private Linux Unix socket."""
import argparse
import asyncio
import hashlib
import json
import logging
import os
import signal
import socket
import stat
import sys
from contextlib import contextmanager, suppress
from pathlib import Path

from tools import ai_protocol as ipc
from tools.b5_infer import SnapshotScorer

# docs/lightgbm-b5-validation-2026-12-02.json pins the model, scaler, order and threshold.
MANIFEST_SHA256 = "8e64bf5a9e3580d4a1418424d23ac2fafa8748ec380f23a97af786bbef1b45a1"
MAX_CLIENTS = 16
IDLE_SECONDS = 30
IO_SECONDS = ipc.TIMEOUT_MS / 1000
LOG = logging.getLogger("miniips_ai")


def load_model(directory):
    manifest = (directory / "manifest.json").read_bytes()
    if hashlib.sha256(manifest).hexdigest() != MANIFEST_SHA256:
        raise ValueError("expected the verified C0 LightGBM bundle")
    if json.loads(manifest)["feature_names"] != [field["title"] for field in ipc.FIELDS]:
        raise ValueError("C0 and B5 feature orders differ")
    return SnapshotScorer(directory)


def encode(message):
    return (json.dumps(message, separators=(",", ":"), allow_nan=False) + "\n").encode()


def respond(request, scorer):
    identity = {key: request[key] for key in ipc.CORRELATION}
    try:
        prediction = scorer.predict(ipc.model_input(request))
        fields = ("model_version", "score", "threshold", "suspicious")
        result = {key: prediction[key] for key in fields}
        reply = encode(dict(identity, status="ok", **result))
        ipc.parse_response(reply, request)
        return reply
    except Exception as error:
        # Never echo model diagnostics, raw requests or private paths to the client.
        LOG.error("prediction failed (%s)", type(error).__name__)
        return encode(dict(identity, status="error", error_code="inference_failed"))


@contextmanager
def private_socket(path):
    """Bind without replacing an existing entry. Use the same directory for cleanup."""
    parent = path.parent
    if not path.is_absolute() or parent.resolve(strict=True) != parent or path.name in ("", ".."):
        raise ValueError("expected an absolute, symlink-free socket path")
    if len(os.fsencode(path)) > 107:
        raise ValueError("Unix socket path exceeds 107 bytes")
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("socket directory must be owned by this user with mode 0700")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            # Bind relative to the pinned directory even if an ancestor is renamed.
            mask = os.umask(0o177)
            try:
                listener.bind(f"/proc/self/fd/{directory}/{path.name}")
            finally:
                os.umask(mask)
            bound = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISSOCK(bound.st_mode):
                raise ValueError("unexpected socket entry")
            try:
                if stat.S_IMODE(bound.st_mode) != 0o600 or bound.st_uid != os.geteuid():
                    raise ValueError("expected a private socket with mode 0600")
                listener.setblocking(False)
                yield listener
            finally:
                with suppress(FileNotFoundError):
                    current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
                    if os.path.samestat(current, bound):
                        os.unlink(path.name, dir_fd=directory)
    finally:
        os.close(directory)


async def handle_client(reader, writer, scorer):
    try:
        while first := await asyncio.wait_for(reader.read(1), IDLE_SECONDS):
            if first == b"\n":
                break
            # The stream limit excludes the first byte and LF. A partial EOF is never scored.
            tail = await asyncio.wait_for(reader.readuntil(b"\n"), IO_SECONDS)
            request = ipc.parse_request(first + tail)
            writer.write(respond(request, scorer))
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
    except asyncio.IncompleteReadError:
        pass
    except (ValueError, RecursionError, asyncio.LimitOverrunError, OSError) as error:
        writer.transport.abort()
        LOG.warning("client disconnected (%s)", type(error).__name__)
    finally:
        writer.close()


async def serve(path, scorer, stop):
    clients = {}

    def accept(reader, writer):
        if len(clients) >= MAX_CLIENTS or stop.is_set():
            writer.close()
            return
        task = asyncio.create_task(handle_client(reader, writer, scorer))
        clients[task] = writer
        task.add_done_callback(clients.pop)

    # Python 3.13+ otherwise also removes the socket file on close.
    options = {"cleanup_socket": False} if sys.version_info >= (3, 13) else {}
    with private_socket(path) as listener:
        server = await asyncio.start_unix_server(
            accept, sock=listener, limit=ipc.MAX_FRAME - 2, backlog=MAX_CLIENTS, **options
        )
        try:
            LOG.info("ready")
            await stop.wait()
        finally:
            server.close()
            # A client that stopped reading must not hold the server open on shutdown.
            for task, writer in clients.items():
                writer.transport.abort()
                task.cancel()
            await asyncio.gather(*clients, return_exceptions=True)
            await server.wait_closed()


async def run(args):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    scorer = load_model(args.model_dir)
    await serve(args.socket, scorer, stop)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--socket", type=Path,
                        default=Path(f"/run/user/{os.geteuid()}/miniips-ai.sock"))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    try:
        asyncio.run(run(args))
    except (ImportError, ValueError, OSError, RuntimeError) as error:
        parser.exit(1, f"server startup or shutdown failed: {error}\n")


if __name__ == "__main__":
    main()
