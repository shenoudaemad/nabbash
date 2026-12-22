# nabbash

A read-only Rust CLI for recovering files from raw disk images. It can scan for JPEG, PNG, PDF, ZIP, and MP4 signatures, or try to reconstruct a deleted file from its surviving ext4 inode. Neither mode mounts the image. Use a copy of a disk you own or have permission to inspect, and write recovered files to another drive.

![Actual terminal run carving a 2 GiB image and finding 20 files](terminal.png)

*This screenshot shows a separate run from the timed benchmark below.*

## Run it on Linux x86-64

Download `nabbash-linux-x86_64` from [Releases](../../releases), or build from source with `cargo build --release --locked`. Use a new output directory each time. Existing outputs are never overwritten.

```sh
chmod +x nabbash-linux-x86_64
./nabbash-linux-x86_64 info partition.ext4
./nabbash-linux-x86_64 carve disk.img -o carved --min-size 1K
./nabbash-linux-x86_64 undelete partition.ext4 -o inode --no-names
```

- **Carve** scans in 4 MiB chunks. It recognizes format structures and writes candidate files. It does not know whether a candidate was deleted, still live, or embedded in another file. For 512-byte MBR or GPT partitions, use `partitions` then `--partition N`; `--offset BYTES` is also available.
- **Undelete** reads ext4 inode metadata and follows the block map it finds. If the metadata survives, this can restore the order of physically separate extents without guessing. Even a full-length inode result cannot prove the original bytes survived.
- Each run writes `report.json` with candidate paths, offsets relative to the selected region, sizes, and SHA-256. Parser status is not proof of an exact match. Treat recovered files as untrusted; inspect them in a safe environment.

## Measured recovery

One 2 GiB (2,147,483,648-byte) sparse ext4 image containing 20 known synthetic files: four each of JPEG, PNG, PDF, ZIP and MP4. The benchmark created the filesystem with `mkfs.ext4`, copied the fixtures at creation, recorded their inode IDs and offsets, and deleted them offline with `debugfs rm`. A second copy had one 4 KiB block deliberately overwritten in each of five deleted files: the headers of one JPEG and one PDF, and the second blocks of one PNG, one ZIP and one MP4. This targeted test is not a simulation of normal SSD reuse or mounted `rm`.

| Scenario | Method | Exact | Damaged | Missing | Time |
|---|---|---:|---:|---:|---:|
| Deleted | Carve | 20 | 0 | 0 | 2.848 s |
| Deleted | Ext4 inode | 20 | 0 | 0 | 0.014 s |
| After overwrite | Carve | 15 | 3 | 2 | 2.780 s |
| After overwrite | Ext4 inode | 15 | 5 | 0 | 0.009 s |

**Exact** means SHA-256 matched the original. **Damaged** means a candidate at that original's start offset (carve) or inode number (undelete) did not match the original SHA-256, whether it still opened or not. **Missing** means no candidate matched that offset or inode. No extra candidates in these four runs. The times are from one run per scenario and method in a Linux x86-64 VM, with a sparse image and no cache flush. They include recovery writes but exclude fixture generation and report serialization. Inode mode ran with `--no-names`; it did not sweep the full image.

![Benchmark chart: exact, damaged and missing counts before and after overwriting five blocks](benchmark.png)

![Thumbnails made from the eight recovered JPEG and PNG output files, all exact matches](recovered.png)

The benchmark also split an intact ZIP immediately before its central directory by inserting 4 KiB of unrelated bytes. The carver joined the two surviving ranges and reproduced the original SHA-256. This verifies one controlled fragmentation case; it does not show recovery from arbitrary fragmentation or reconstruction of bytes physically lost to overwrite.

To rerun on Linux, install Python 3.10+, Pillow, ReportLab, FFmpeg and e2fsprogs, then run:

```sh
cargo test --locked
cargo build --release --locked
python3 benchmark.py target/release/nabbash /tmp/nabbash-new-benchmark
```

The target directory must not exist. [Per-file results and fixture hashes](results.json) and captured logs: [baseline carve](deleted-carve.txt), [baseline inode](deleted-undelete.txt), [overwritten carve](overwritten-carve.txt), [overwritten inode](overwritten-undelete.txt).

## Limits

- Mounted Linux `rm`, journal-based undelete, encrypted images, real USB/SSD hardware, TRIM impact, and Windows: **not measured**. ext4 may clear a file's pointers during normal deletion; this version does not replay the journal or unlock encrypted volumes. If TRIM or an overwrite removes bytes from the image, no parser can recover those bytes from that image alone.
- Arbitrary fragmentation and block reuse can mix data from different files. Best-effort carving is format-specific. PDF incremental updates, some MP4 layouts, ZIP64, split archives, and disk-sector layouts other than the basic 512-byte lookup are not covered by the benchmark. Original path and filename recovery is not guaranteed.
- The carver does not decode all candidate payloads. Non-target formats need surviving inode metadata, and filesystems other than ext4 were not measured. This is an experimental release, not a replacement for backups or validated forensic workflows.

MIT licensed.
