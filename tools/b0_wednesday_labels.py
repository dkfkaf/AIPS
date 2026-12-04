"""Read one pinned corrected-label ZIP member, retaining fixed time windows."""
import argparse
import csv
from dataclasses import dataclass
import hashlib
import io
import json
import pathlib
import tempfile
import urllib.request
import zipfile

from tools.b0_dataset_audit import _integer, parse_timestamp

URL = "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip"
VERSION = '"147a2455-5fa525a6eab30"'
SIZE = 343549013


@dataclass(frozen=True)
class Sample:
    filename: str
    crc: int
    file_size: int
    compressed_size: int
    budget_mib: int
    windows: tuple[tuple[str, str], ...]
    core_starts: tuple[str, ...]


SAMPLES = {
    "wednesday": Sample(
        "wednesday.csv", 0xF5B1C8F4, 291290505, 89163460, 92,
        (("2017-07-05 11:46:00", "2017-07-05 11:54:00"),
         ("2017-07-05 14:05:00", "2017-07-05 14:13:00")),
        ("2017-07-05 11:51:00.000000", "2017-07-05 14:10:03.231753"),
    ),
    "thursday": Sample(
        "thursday.csv", 0xFE95440C, 189519159, 54809596, 56,
        (("2017-07-06 12:03:00", "2017-07-06 12:10:01"),
         ("2017-07-06 12:23:00", "2017-07-06 12:39:01")),
        ("2017-07-06 12:05:00.000000", "2017-07-06 12:25:00.000000"),
    ),
    "friday": Sample(
        "friday.csv", 0x2ACDECD2, 285188226, 77431866, 80,
        (("2017-07-07 12:03:00", "2017-07-07 12:10:01"),
         ("2017-07-07 18:55:00", "2017-07-07 19:01:31")),
        ("2017-07-07 12:05:00.000000", "2017-07-07 18:57:00.000000"),
    ),
}


def selected_contexts(timestamp, duration, windows, core_starts):
    end_us = parse_timestamp(timestamp) + duration
    contexts = []
    for index, ((begin, end), core_start) in enumerate(zip(windows, core_starts, strict=True)):
        earlier = timestamp < begin and end_us >= core_start
        if earlier or begin <= timestamp < end:
            contexts.append((index, earlier))
    return contexts


class RangedArchive(io.RawIOBase):
    def __init__(self, budget_bytes):
        self.pos = self.start = self.total = 0
        self.budget_bytes = budget_bytes
        self.cache = b""
        self.ranges = []

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        new = (0, self.pos, SIZE)[whence] + offset
        if not 0 <= new <= SIZE:
            raise ValueError("invalid ZIP seek")
        self.pos = new
        return new

    def read(self, size=-1):
        size = SIZE - self.pos if size < 0 else min(size, SIZE - self.pos)
        if size > 4 * 1024 * 1024:
            raise ValueError("unexpected ZIP read size")
        if not size:
            return b""
        if self.pos < self.start or self.pos + size > self.start + len(self.cache):
            first = self.pos
            last = min(SIZE, first + max(size, 2 * 1024 * 1024)) - 1
            length = last - first + 1
            if self.total + length > self.budget_bytes:
                raise ValueError("HTTP budget exceeded")
            headers = {"Range": f"bytes={first}-{last}", "If-Range": VERSION,
                       "Accept-Encoding": "identity"}
            request = urllib.request.Request(URL, headers=headers)
            with urllib.request.urlopen(request, timeout=40) as response:
                if (response.status != 206 or response.headers.get("ETag") != VERSION
                        or response.headers.get("Content-Range") != f"bytes {first}-{last}/{SIZE}"):
                    raise ValueError("unexpected source version or HTTP range")
                data = response.read(length + 1)
            if len(data) != length:
                raise ValueError("short HTTP range")
            self.cache, self.start = data, first
            self.total += length
            self.ranges.append([first, last])
        begin = self.pos - self.start
        self.pos += size
        return self.cache[begin:begin + size]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    parser.add_argument("--day", choices=SAMPLES, default="wednesday")
    args = parser.parse_args()
    directory = args.output_dir
    sample = SAMPLES[args.day]
    output = directory / "labels.csv"
    report = directory / "label-receipt.json"
    if output.exists() or report.exists():
        raise FileExistsError("verified label artifacts already present")
    source = RangedArchive(sample.budget_mib * 1024 * 1024)
    core_starts = tuple(parse_timestamp(value) for value in sample.core_starts)
    counts = [0] * len(sample.windows)
    earlier_overlaps = [0] * len(sample.windows)
    with tempfile.TemporaryDirectory(prefix="b0-label-", dir=directory) as temp_dir:
        temporary = pathlib.Path(temp_dir) / "labels.partial.csv"
        with zipfile.ZipFile(source) as archive:
            info = archive.getinfo(sample.filename)
            if (info.CRC, info.file_size, info.compress_size) != (sample.crc, sample.file_size, sample.compressed_size):
                raise ValueError("unexpected source member")
            with archive.open(info) as compressed, temporary.open("x", encoding="utf-8", newline="") as target:
                reader = csv.reader(io.TextIOWrapper(compressed, encoding="utf-8-sig", newline=""), strict=True)
                header = next(reader)
                if len(set(header)) != len(header):
                    raise ValueError("duplicate source headers")
                stamp = header.index("Timestamp")
                duration = header.index("Flow Duration")
                writer = csv.writer(target, lineterminator="\n")
                writer.writerow(header)
                for total_rows, row in enumerate(reader, 1):
                    if len(row) != len(header):
                        raise ValueError(f"source field count differs at row {total_rows}")
                    contexts = selected_contexts(row[stamp], _integer(row[duration], "Flow Duration"),
                                                 sample.windows, core_starts)
                    for index, earlier in contexts:
                        counts[index] += 1
                        earlier_overlaps[index] += int(earlier)
                    if contexts:
                        writer.writerow(row)
        # Reaching member EOF makes zipfile validate its CRC before publication.
        if not all(counts):
            raise ValueError("one of the retained windows is empty")
        with temporary.open("rb") as staged, output.open("xb") as ready:
            for block in iter(lambda: staged.read(1024 * 1024), b""):
                ready.write(block)
    with report.open("x", encoding="utf-8") as stream:
        json.dump({"source": URL, "etag": VERSION, "http_bytes": source.total,
                   "http_ranges": source.ranges, "member": info.filename,
                   "member_crc32": f"{info.CRC:08x}", "member_crc_verified": True,
                   "full_member_rows": total_rows, "windows_utc": sample.windows,
                   "retained_rows": counts, "earlier_overlaps_with_core": earlier_overlaps,
                   "sha256": hashlib.sha256(output.read_bytes()).hexdigest()},
                  stream, indent=2)
    print(f"Verified CRC; rows={total_rows}, retained={counts}, earlier={earlier_overlaps}, bytes={source.total}")


if __name__ == "__main__":
    main()
