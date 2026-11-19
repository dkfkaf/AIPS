import csv
import hashlib
import io
import json
import pathlib
import urllib.request
import zipfile
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent
URL = "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip"
SIZE = 343549013
ETAG = '"147a2455-5fa525a6eab30"'


class BoundedArchive(io.RawIOBase):
    def __init__(self):
        self.position = self.received = 0
        self.cache_start = 0
        self.cache = b""
        self.ranges = []

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        self.position = offset + (SIZE if whence == 2 else self.position if whence == 1 else 0)
        if not 0 <= self.position <= SIZE:
            raise ValueError("Invalid archive offset")
        return self.position

    def tell(self):
        return self.position

    def read(self, size=-1):
        size = SIZE - self.position if size < 0 else min(size, SIZE - self.position)
        if size == 0:
            return b""
        if size > 1048576:
            raise RuntimeError("Unexpected large single read")
        if not self.cache_start <= self.position or self.position + size > self.cache_start + len(self.cache):
            start = self.position
            length = min(max(size, 524288), SIZE - start)
            if self.received + length > 8388608:
                raise RuntimeError("8MiB acquisition budget exceeded")
            end = start + length - 1
            request = urllib.request.Request(URL, headers={
                "Range": f"bytes={start}-{end}", "If-Range": ETAG, "Accept-Encoding": "identity"})
            with urllib.request.urlopen(request, timeout=30) as response:
                expected = f"bytes {start}-{end}/{SIZE}"
                if response.status != 206 or response.headers.get("Content-Range") != expected or response.headers.get("ETag") != ETAG:
                    raise RuntimeError("Archive version or exact Range response mismatch")
                self.cache = response.read(length + 1)
            if len(self.cache) != length:
                raise RuntimeError("Incomplete or oversized response")
            self.cache_start = start
            self.received += length
            self.ranges.append([start, end])
        begin = self.position - self.cache_start
        result = self.cache[begin:begin + size]
        self.position += len(result)
        return result


def main():
    target = ROOT / "data/b0"
    target.mkdir(parents=True, exist_ok=True)
    output = target / "cns2022-wednesday-prefix.csv"
    if output.exists():
        raise RuntimeError("Existing sample preserved; choose a new file")
    remote = BoundedArchive()
    with zipfile.ZipFile(remote) as archive:
        info = archive.getinfo("wednesday.csv")
        with archive.open(info) as compressed:
            reader = csv.DictReader(io.TextIOWrapper(compressed, encoding="utf-8-sig", newline=""))
            header = reader.fieldnames
            rows = []
            for row in reader:
                if None in row or any(value is None for value in row.values()):
                    raise RuntimeError("CSV field count mismatch")
                rows.append(row)
                if len(rows) == 5000:
                    break
    with output.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    fields = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol",
              "Timestamp", "Flow Duration", "Total TCP Flow Time", "Label", "Attempted Category"]
    report = {
        "date": "2026-11-18", "url": URL, "archive_bytes": SIZE, "archive_etag": ETAG,
        "member": info.filename, "member_uncompressed_bytes": info.file_size,
        "member_compressed_bytes": info.compress_size, "member_crc32_metadata": f"{info.CRC:08x}",
        "member_crc_verified": False, "archive_sha256": None,
        "bytes_received": remote.received, "ranges": remote.ranges,
        "row_policy": "first 5000 source rows; normalized CSV serialization; join feasibility only",
        "rows": len(rows), "header": header, "labels": dict(Counter(row.get("Label", "<missing>") for row in rows)),
        "first_rows": [{field: row.get(field) for field in fields} for row in rows[:3]],
        "sample": output.relative_to(ROOT).as_posix(),
        "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    }
    (ROOT / "build-b0-work/label-acquisition.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
