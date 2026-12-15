"""C1 stream and lifecycle tests. The CLI test also uses the verified local B5 model."""
import asyncio
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from miniips_ai import server
from tools import ai_protocol as ipc

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "build-b5-work/lightgbm-flow-v1-b5-1"
EXAMPLES = json.loads((ipc.PROTOCOL / "ai.examples.json").read_bytes())
REQUEST = EXAMPLES["request"]
FRAME = server.encode(REQUEST)


class SocketTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.folder / "test.sock"

    def test_path_ownership_and_no_replacement(self):
        with server.private_socket(self.path) as active:
            active.listen()
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            with self.assertRaises(OSError), server.private_socket(self.path):
                pass
            self.path.unlink()
            self.path.write_bytes(b"keep")
        with self.assertRaises(OSError), server.private_socket(self.path):
            pass
        self.assertEqual(self.path.read_bytes(), b"keep")

    def test_rejects_symlinks_and_shared_directories(self):
        private = self.folder / "private"
        private.mkdir(mode=0o700)
        self.path.symlink_to(private, target_is_directory=True)
        for path in (self.path, self.path / "server.sock"):
            with self.assertRaises((OSError, ValueError)), server.private_socket(path):
                pass
        self.assertTrue(self.path.is_symlink())
        private.chmod(0o755)
        with self.assertRaises(ValueError), server.private_socket(private / "test.sock"):
            pass

    def test_untrusted_manifest_stops_startup(self):
        (self.folder / "manifest.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "verified"):
            server.load_model(self.folder)


class ClientTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "test.sock"
        self.scorer = Mock()
        self.scorer.predict.return_value = EXAMPLES["ok"]
        self.stop = asyncio.Event()
        self.task = asyncio.create_task(server.serve(self.path, self.scorer, self.stop))
        self.addAsyncCleanup(self.shutdown)
        async with asyncio.timeout(3):
            while not self.path.exists() and not self.task.done():
                await asyncio.sleep(0.005)
        if self.task.done():
            await self.task

    async def shutdown(self):
        self.stop.set()
        await asyncio.wait_for(self.task, 3)
        self.assertFalse(self.path.exists())

    async def connect(self):
        reader, writer = await asyncio.open_unix_connection(self.path)
        self.addCleanup(writer.close)
        return reader, writer

    async def read(self, reader):
        return await asyncio.wait_for(reader.readline(), 2)

    async def test_fragmentation_exact_limit_and_pipelining(self):
        reader, writer = await self.connect()
        second = dict(REQUEST, request_id=ipc.request_id(1, 2), protocol="udp")
        writer.write(FRAME[:5])
        await asyncio.sleep(0.005)
        self.scorer.predict.assert_not_called()
        writer.write(FRAME[5:] + server.encode(second).rjust(ipc.MAX_FRAME))
        for request in (REQUEST, second):
            reply = ipc.parse_response(await self.read(reader), request)
            self.assertTrue(reply["suspicious"])
        self.assertEqual(self.scorer.predict.call_count, 2)
        self.scorer.predict.assert_called_with(ipc.model_input(REQUEST))

    async def test_malformed_closes_only_bad_peer_and_accepts_reconnect(self):
        other, good = await self.connect()
        bad_frames = [
            b"\xff\n", b"\n", b"{}\n", FRAME.replace(b'"tcp"', b'"icmp"'),
            FRAME.replace(b'"flow_id":', b'"flow_id":"flow-1","flow_id":'),
            FRAME.replace(b"2100", b"NaN"), FRAME.rjust(ipc.MAX_FRAME + 1),
            b" " * ipc.MAX_FRAME, FRAME[:-1] + b"\r\n",
        ]
        with self.assertLogs(server.LOG, "WARNING"):
            for frame in bad_frames:
                reader, writer = await self.connect()
                writer.write(frame)
                self.assertEqual(await self.read(reader), b"")
                writer.close()
        self.scorer.predict.assert_not_called()
        good.write(FRAME)
        self.assertEqual(ipc.parse_response(await self.read(other), REQUEST)["status"], "ok")

    async def test_partial_eof_and_stalled_peer(self):
        reader, writer = await self.connect()
        writer.write(FRAME[:-1])
        writer.write_eof()
        self.assertEqual(await self.read(reader), b"")
        reader, writer = await self.connect()
        writer.write(b"{")
        with self.assertLogs(server.LOG, "WARNING"):
            self.assertEqual(await self.read(reader), b"")
        self.scorer.predict.assert_not_called()

    async def test_model_error_is_correlated_and_connection_recovers(self):
        reader, writer = await self.connect()
        self.scorer.predict.side_effect = [
            RuntimeError("private detail"), dict(EXAMPLES["ok"], score=float("nan")), EXAMPLES["ok"]
        ]
        with self.assertLogs(server.LOG, "ERROR") as logs:
            writer.write(FRAME * 3)
            for status in ("error", "error", "ok"):
                msg = ipc.parse_response(await self.read(reader), REQUEST)
                self.assertEqual(msg["status"], status)
                if status == "error":
                    self.assertEqual(msg["error_code"], "inference_failed")
        self.assertNotIn("private detail", str(logs.output))

    async def test_bounded_connections_and_stop_during_read(self):
        peers = [await self.connect() for _ in range(server.MAX_CLIENTS)]
        reader, _ = await self.connect()
        self.assertEqual(await self.read(reader), b"")
        self.stop.set()
        self.assertEqual(await self.read(peers[0][0]), b"")


@unittest.skipUnless((BUNDLE / "manifest.json").is_file(), "verified B5 bundle is local only")
class ModelServerTest(unittest.TestCase):
    def test_real_model_restart_and_signals(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        path = folder / "ai.sock"
        # Thursday, snapshot 1 of Flow 3253. Saved score exactly equals the B5 threshold.
        values = [2311.486, 3, 1, 520, 60, 173.33333333333334, 60.0, 1155.743, 0.0,
                  2, 3, 0, 0, 1, 1.7304885255632092, 250.92083620666534]
        names = (field["title"] for field in ipc.FIELDS)
        at_threshold = dict(REQUEST, request_id=ipc.request_id(1, 2), flow_id="flow-3253",
                            snapshot_id=1, captured_at_ms=1499343975724,
                            features=dict(zip(names, values, strict=True)))
        command = [sys.executable, "-m", "miniips_ai.server", "--model-dir", BUNDLE, "--socket", path]
        for sig in (signal.SIGTERM, signal.SIGINT):
            with subprocess.Popen(command, cwd=ROOT, stderr=subprocess.PIPE) as proc:
                try:
                    deadline = time.monotonic() + 120
                    while not path.exists():
                        if proc.poll() is not None:
                            self.fail(proc.stderr.read().decode())
                        if time.monotonic() >= deadline:
                            self.fail("server did not bind")
                        time.sleep(0.05)
                    for request in (REQUEST, at_threshold):
                        with socket.socket(socket.AF_UNIX) as client:
                            client.settimeout(5)
                            client.connect(os.fspath(path))
                            client.sendall(server.encode(request))
                            with client.makefile("rb") as stream:
                                msg = ipc.parse_response(stream.readline(ipc.MAX_FRAME), request)
                            if request is REQUEST:
                                self.assertAlmostEqual(msg["score"], 0.0013023741546085827)
                                self.assertFalse(msg["suspicious"])
                            else:
                                self.assertEqual(msg["score"], msg["threshold"])
                                self.assertTrue(msg["suspicious"])
                                proc.send_signal(sig)
                                self.assertEqual(proc.wait(timeout=10), 0)
                                self.assertFalse(path.exists())
                finally:
                    if proc.poll() is None:
                        proc.kill()
