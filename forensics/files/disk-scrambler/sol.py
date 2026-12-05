#!/usr/bin/env python3

import os
import re
import csv
import json
import struct
import hashlib
from pathlib import Path
from datetime import datetime, timedelta


# ============================================================
# CONFIG
# ============================================================

IMAGE = "disk.img"

OUT = Path("recovered")
FILES = OUT / "files"

# Don't attempt absurdly large files by default.
# Change to None if you want unlimited recovery.
MAX_FILE_SIZE = 4 * 1024 * 1024 * 1024

# Minimum amount of an MFT record that must be present in an
# xxd reconstruction before accepting it.
XXD_RECORD_COVERAGE = 0.90

# Search for xxd anywhere in the image.
# Large images can require significant RAM.
LOAD_ENTIRE_IMAGE = True


# ============================================================
# BASIC INTEGER HELPERS
# ============================================================

def u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


def i8(data, off):
    return struct.unpack_from("<b", data, off)[0]


def ntfs_time(value):
    if value == 0:
        return ""

    try:
        epoch = datetime(1601, 1, 1)
        return (
            epoch +
            timedelta(microseconds=value / 10)
        ).isoformat()
    except Exception:
        return str(value)


def safe_name(name):
    if not name:
        return "_unnamed"

    # Keep NTFS names mostly intact but make them filesystem-safe.
    bad = '<>:"/\\|?*'

    for c in bad:
        name = name.replace(c, "_")

    return name


# ============================================================
# BOOT SECTOR
# ============================================================

def parse_boot(f):

    f.seek(0)
    boot = f.read(512)

    if len(boot) != 512:
        raise RuntimeError("Could not read boot sector")

    print("=" * 70)
    print("NTFS BOOT SECTOR")
    print("=" * 70)

    if boot[3:7] == b"NTFS":
        print("[+] NTFS signature detected")
    else:
        print("[!] WARNING: boot sector does not contain NTFS")

    bytes_per_sector = u16(boot, 0x0B)
    sectors_per_cluster = boot[0x0D]

    cluster_size = (
        bytes_per_sector *
        sectors_per_cluster
    )

    total_sectors = u64(boot, 0x28)

    mft_lcn = u64(boot, 0x30)
    mftmirr_lcn = u64(boot, 0x38)

    # Signed byte.
    clusters_per_record = i8(boot, 0x40)

    if clusters_per_record < 0:
        record_size = 2 ** (-clusters_per_record)
    else:
        record_size = (
            clusters_per_record *
            cluster_size
        )

    clusters_per_index = i8(boot, 0x44)

    if clusters_per_index < 0:
        index_size = 2 ** (-clusters_per_index)
    else:
        index_size = (
            clusters_per_index *
            cluster_size
        )

    print(f"Bytes / sector    : {bytes_per_sector}")
    print(f"Sectors / cluster : {sectors_per_cluster}")
    print(f"Cluster size      : {cluster_size}")
    print(f"Total sectors     : {total_sectors:,}")
    print(f"$MFT LCN          : {mft_lcn}")
    print(f"$MFTMirr LCN      : {mftmirr_lcn}")
    print(f"MFT record size   : {record_size}")
    print(f"Index record size : {index_size}")

    print()

    return {
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size": cluster_size,
        "total_sectors": total_sectors,
        "mft_lcn": mft_lcn,
        "mftmirr_lcn": mftmirr_lcn,
        "record_size": record_size,
        "index_size": index_size,
    }


# ============================================================
# NTFS USA FIXUP
# ============================================================

def fixup(record):

    if len(record) < 48:
        return None

    if record[:4] != b"FILE":
        return None

    try:

        usa_offset = u16(record, 4)
        usa_count = u16(record, 6)

        if usa_offset + usa_count * 2 > len(record):
            return None

        usn = record[
            usa_offset:
            usa_offset + 2
        ]

        fixed = bytearray(record)

        for i in range(1, usa_count):

            sector_end = (
                i * 512 - 2
            )

            if sector_end + 2 > len(fixed):
                return None

            if fixed[
                sector_end:
                sector_end + 2
            ] != usn:
                return None

            replacement = record[
                usa_offset + i * 2:
                usa_offset + i * 2 + 2
            ]

            fixed[
                sector_end:
                sector_end + 2
            ] = replacement

        return bytes(fixed)

    except Exception:
        return None


# ============================================================
# MFT RECORD HEADER
# ============================================================

def record_header(record):

    if len(record) < 48:
        return None

    if record[:4] != b"FILE":
        return None

    try:

        return {
            "sequence": u16(record, 16),
            "hard_links": u16(record, 18),
            "first_attr": u16(record, 20),
            "flags": u16(record, 22),
            "used_size": u32(record, 24),
            "allocated_size": u32(record, 28),
            "base_record": u64(record, 32),
            "next_attr": u16(record, 40),
        }

    except Exception:
        return None


# ============================================================
# ATTRIBUTE ITERATOR
# ============================================================

def attributes(record):

    hdr = record_header(record)

    if not hdr:
        return

    pos = hdr["first_attr"]

    while pos + 8 <= len(record):

        attr_type = u32(record, pos)

        if attr_type == 0xFFFFFFFF:
            break

        if attr_type == 0:
            break

        if pos + 16 > len(record):
            break

        length = u32(record, pos + 4)

        if length < 16:
            break

        if pos + length > len(record):
            break

        nonresident = record[pos + 8]

        yield (
            pos,
            attr_type,
            length,
            nonresident,
            record[pos:pos + length]
        )

        pos += length


# ============================================================
# FILE NAME ATTRIBUTE
# ============================================================

def parse_filename(attr):

    if len(attr) < 24:
        return None

    if attr[8] != 0:
        return None

    try:

        value_length = u32(attr, 16)
        value_offset = u16(attr, 20)

        start = value_offset
        end = start + value_length

        if end > len(attr):
            return None

        value = attr[start:end]

        if len(value) < 66:
            return None

        parent_reference = u64(value, 0)

        parent_record = (
            parent_reference &
            0xFFFFFFFFFFFF
        )

        created = u64(value, 8)
        modified = u64(value, 16)
        changed = u64(value, 24)
        accessed = u64(value, 32)

        allocated_size = u64(value, 40)
        real_size = u64(value, 48)

        name_length = value[64]
        namespace = value[65]

        name_end = (
            66 +
            name_length * 2
        )

        if name_end > len(value):
            return None

        name = value[
            66:name_end
        ].decode(
            "utf-16le",
            errors="replace"
        )

        return {
            "parent": parent_record,
            "name": name,
            "namespace": namespace,
            "allocated_size": allocated_size,
            "real_size": real_size,
            "created": ntfs_time(created),
            "modified": ntfs_time(modified),
            "changed": ntfs_time(changed),
            "accessed": ntfs_time(accessed),
        }

    except Exception:
        return None


# ============================================================
# RUNLIST
# ============================================================

def parse_runlist(data):

    runs = []

    pos = 0

    current_lcn = 0
    current_vcn = 0

    while pos < len(data):

        header = data[pos]
        pos += 1

        if header == 0:
            break

        length_size = header & 0x0F
        offset_size = (
            header >> 4
        ) & 0x0F

        if length_size == 0:
            break

        if (
            pos +
            length_size +
            offset_size
            >
            len(data)
        ):
            break

        length = int.from_bytes(
            data[
                pos:
                pos + length_size
            ],
            "little",
            signed=False
        )

        pos += length_size

        if offset_size:

            delta = int.from_bytes(
                data[
                    pos:
                    pos + offset_size
                ],
                "little",
                signed=True
            )

            current_lcn += delta

            lcn = current_lcn

        else:

            # Sparse run.
            lcn = None

        pos += offset_size

        runs.append({
            "vcn": current_vcn,
            "length": length,
            "lcn": lcn,
        })

        current_vcn += length

    return runs


# ============================================================
# DATA ATTRIBUTE
# ============================================================

def parse_data(attr):

    if len(attr) < 24:
        return None

    nonresident = attr[8]

    # --------------------------------------------------------
    # Resident
    # --------------------------------------------------------

    if nonresident == 0:

        try:

            value_length = u32(attr, 16)
            value_offset = u16(attr, 20)

            if (
                value_offset +
                value_length >
                len(attr)
            ):
                return None

            value = attr[
                value_offset:
                value_offset + value_length
            ]

            return {
                "resident": True,
                "size": len(value),
                "allocated_size": len(value),
                "initialized_size": len(value),
                "data": value,
                "runs": [],
            }

        except Exception:
            return None

    # --------------------------------------------------------
    # Non-resident
    # --------------------------------------------------------

    try:

        start_vcn = u64(attr, 16)
        end_vcn = u64(attr, 24)

        run_offset = u16(attr, 32)

        allocated_size = u64(attr, 40)
        real_size = u64(attr, 48)
        initialized_size = u64(attr, 56)

        runs = parse_runlist(
            attr[run_offset:]
        )

        return {
            "resident": False,
            "size": real_size,
            "allocated_size": allocated_size,
            "initialized_size": initialized_size,
            "data": None,
            "runs": runs,
            "start_vcn": start_vcn,
            "end_vcn": end_vcn,
        }

    except Exception:
        return None


# ============================================================
# PARSE MFT RECORD
# ============================================================

def parse_record(record, record_number):

    fixed = fixup(record)

    if fixed is None:
        return None

    hdr = record_header(fixed)

    if hdr is None:
        return None

    filenames = []
    datas = []

    standard_info = None

    for (
        offset,
        attr_type,
        attr_length,
        nonresident,
        attr
    ) in attributes(fixed):

        # $STANDARD_INFORMATION
        if attr_type == 0x10:

            if not nonresident:

                try:

                    value_length = u32(
                        attr,
                        16
                    )

                    value_offset = u16(
                        attr,
                        20
                    )

                    value = attr[
                        value_offset:
                        value_offset +
                        value_length
                    ]

                    if len(value) >= 32:

                        standard_info = {
                            "created": ntfs_time(
                                u64(value, 0)
                            ),
                            "modified": ntfs_time(
                                u64(value, 8)
                            ),
                            "changed": ntfs_time(
                                u64(value, 16)
                            ),
                            "accessed": ntfs_time(
                                u64(value, 24)
                            ),
                        }

                except Exception:
                    pass

        # $FILE_NAME
        elif attr_type == 0x30:

            fn = parse_filename(attr)

            if fn:
                filenames.append(fn)

        # $DATA
        elif attr_type == 0x80:

            d = parse_data(attr)

            if d:
                datas.append(d)

    preferred = None

    # Prefer Win32 / DOS+Win32 filename.
    for fn in filenames:

        if fn["namespace"] in (1, 3):

            preferred = fn
            break

    if preferred is None and filenames:
        preferred = filenames[0]

    return {
        "record": record_number,
        "sequence": hdr["sequence"],
        "flags": hdr["flags"],
        "allocated": bool(
            hdr["flags"] & 1
        ),
        "directory": bool(
            hdr["flags"] & 2
        ),
        "used_size": hdr["used_size"],
        "allocated_size": hdr["allocated_size"],
        "base_record": hdr["base_record"],
        "file_names": filenames,
        "preferred_name": preferred,
        "data": datas,
        "standard_info": standard_info,
        "raw": fixed,
    }


# ============================================================
# READ MFT FROM DISK
# ============================================================

def read_physical_mft(f, boot):

    cluster = boot["cluster_size"]
    record_size = boot["record_size"]

    mft_offset = (
        boot["mft_lcn"] *
        cluster
    )

    print("=" * 70)
    print("READING PRIMARY $MFT")
    print("=" * 70)

    print(
        f"$MFT offset: "
        f"0x{mft_offset:x}"
    )

    # Read record 0 first.
    f.seek(mft_offset)

    raw0 = f.read(record_size)

    rec0 = parse_record(
        raw0,
        0
    )

    if not rec0:

        print(
            "[!] Primary MFT record 0 "
            "is not valid."
        )

        return {}, 0

    # Determine MFT length from record 0's $DATA.
    mft_data = None

    for d in rec0["data"]:

        if not d["resident"]:

            mft_data = d
            break

    if not mft_data:

        print(
            "[!] Could not obtain "
            "$MFT data runlist."
        )

        return {}, 0

    total_clusters = sum(
        run["length"]
        for run in mft_data["runs"]
    )

    mft_bytes = (
        total_clusters *
        cluster
    )

    record_count = (
        mft_bytes //
        record_size
    )

    print(
        f"MFT clusters : "
        f"{total_clusters:,}"
    )

    print(
        f"MFT size     : "
        f"{mft_bytes:,} bytes"
    )

    print(
        f"MFT records  : "
        f"{record_count:,}"
    )

    records = {}

    # Read each logical MFT record using the MFT runlist.
    # For ordinary unfragmented MFTs this is simply contiguous.
    #
    # We build a list of physical byte ranges first.

    physical_ranges = []

    logical_cluster = 0

    for run in mft_data["runs"]:

        if run["lcn"] is not None:

            physical_ranges.append({
                "vcn": logical_cluster,
                "lcn": run["lcn"],
                "length": run["length"],
            })

        logical_cluster += run["length"]

    def read_mft_bytes(offset, length):

        result = bytearray()

        remaining = length
        current = offset

        while remaining:

            vcn = (
                current //
                cluster
            )

            inside = (
                current %
                cluster
            )

            found = None

            for r in physical_ranges:

                if (
                    r["vcn"] <= vcn <
                    r["vcn"] + r["length"]
                ):
                    found = r
                    break

            if found is None:

                # Sparse.
                take = min(
                    remaining,
                    cluster - inside
                )

                result.extend(
                    b"\x00" * take
                )

                current += take
                remaining -= take

                continue

            cluster_delta = (
                vcn -
                found["vcn"]
            )

            disk_cluster = (
                found["lcn"] +
                cluster_delta
            )

            disk_offset = (
                disk_cluster *
                cluster +
                inside
            )

            take = min(
                remaining,
                cluster - inside
            )

            f.seek(disk_offset)

            chunk = f.read(take)

            if len(chunk) != take:
                break

            result.extend(chunk)

            current += take
            remaining -= take

        return bytes(result)

    valid = 0

    for n in range(record_count):

        raw = read_mft_bytes(
            n * record_size,
            record_size
        )

        parsed = parse_record(
            raw,
            n
        )

        if parsed:

            parsed["source"] = "PHYS"

            records[n] = parsed
            valid += 1

    print(
        f"Valid physical records: "
        f"{valid:,}"
    )

    return records, record_count


# ============================================================
# FIND XXD LINES
# ============================================================

# Example:
#
# 00000790: 46 49 4c 45 ...
#
XXD_RE = re.compile(
    rb"^([0-9a-fA-F]+):\s+"
    rb"((?:[0-9a-fA-F]{2}\s*)+)"
)


def find_xxd(data):

    print()
    print("=" * 70)
    print("SEARCHING FOR EMBEDDED XXD")
    print("=" * 70)

    entries = []

    for line in data.splitlines():

        m = XXD_RE.match(line)

        if not m:
            continue

        try:

            offset = int(
                m.group(1),
                16
            )

            tokens = re.findall(
                rb"[0-9a-fA-F]{2}",
                m.group(2)
            )

            raw = bytes(
                int(x, 16)
                for x in tokens
            )

            if raw:

                entries.append(
                    (offset, raw)
                )

        except Exception:
            continue

    print(
        f"xxd lines found: "
        f"{len(entries):,}"
    )

    if not entries:
        return None

    # Find groups of lines whose offsets are increasing.
    groups = []

    current = []

    previous = None

    for entry in entries:

        offset = entry[0]

        if previous is not None:

            # If offsets jump wildly, start another group.
            if (
                offset < previous or
                offset - previous > 0x100000
            ):

                if current:
                    groups.append(current)

                current = []

        current.append(entry)

        previous = offset

    if current:
        groups.append(current)

    print(
        f"xxd groups: "
        f"{len(groups)}"
    )

    # Select group with largest address span / amount.
    best = max(
        groups,
        key=lambda g: (
            len(g),
            max(x[0] for x in g) -
            min(x[0] for x in g)
        )
    )

    print(
        f"Selected group: "
        f"{len(best):,} lines"
    )

    min_offset = min(
        x[0]
        for x in best
    )

    max_end = max(
        x[0] + len(x[1])
        for x in best
    )

    print(
        f"Original range: "
        f"0x{min_offset:x} - "
        f"0x{max_end:x}"
    )

    size = (
        max_end -
        min_offset
    )

    reconstructed = bytearray(
        b"\x00" * size
    )

    coverage = bytearray(
        b"\x00" * size
    )

    for offset, raw in best:

        pos = (
            offset -
            min_offset
        )

        end = pos + len(raw)

        if (
            pos < 0 or
            end > len(reconstructed)
        ):
            continue

        reconstructed[
            pos:end
        ] = raw

        coverage[
            pos:end
        ] = b"\x01" * len(raw)

    OUT.mkdir(
        exist_ok=True
    )

    xxd_path = (
        OUT /
        "MFT_xxd_reconstructed.bin"
    )

    with open(
        xxd_path,
        "wb"
    ) as f:
        f.write(reconstructed)

    print(
        f"Saved reconstruction: "
        f"{xxd_path}"
    )

    return {
        "start": min_offset,
        "end": max_end,
        "data": bytes(reconstructed),
        "coverage": bytes(coverage),
    }


# ============================================================
# MERGE PHYSICAL + XXD
# ============================================================

def merge_mft(
    physical,
    xxd,
    record_size
):

    print()
    print("=" * 70)
    print("MERGING MFT SOURCES")
    print("=" * 70)

    combined = dict(
        physical
    )

    if xxd is None:

        print(
            "[!] No xxd reconstruction."
        )

        return combined

    start = xxd["start"]
    data = xxd["data"]
    coverage = xxd["coverage"]

    max_record = (
        start +
        len(data)
    ) // record_size

    xxd_records = 0

    for n in range(max_record + 1):

        original_offset = (
            n *
            record_size
        )

        pos = (
            original_offset -
            start
        )

        if pos < 0:
            continue

        if (
            pos +
            record_size >
            len(data)
        ):
            continue

        cov = coverage[
            pos:
            pos + record_size
        ]

        ratio = (
            sum(cov) /
            record_size
        )

        if ratio < XXD_RECORD_COVERAGE:
            continue

        raw = data[
            pos:
            pos + record_size
        ]

        parsed = parse_record(
            raw,
            n
        )

        if not parsed:
            continue

        # Physical wins over xxd.
        if n in combined:
            continue

        parsed["source"] = "XXD"

        combined[n] = parsed

        xxd_records += 1

    print(
        f"Physical records : "
        f"{len(physical):,}"
    )

    print(
        f"XXD records added : "
        f"{xxd_records:,}"
    )

    print(
        f"Combined records : "
        f"{len(combined):,}"
    )

    return combined


# ============================================================
# SAVE MFT
# ============================================================

def save_mft(records, record_size):

    if not records:
        return

    max_record = max(
        records.keys()
    )

    output = bytearray(
        b"\x00" *
        (
            (max_record + 1) *
            record_size
        )
    )

    for n, record in records.items():

        pos = (
            n *
            record_size
        )

        output[
            pos:
            pos + record_size
        ] = record["raw"]

    path = (
        OUT /
        "MFT_recovered.bin"
    )

    with open(path, "wb") as f:
        f.write(output)

    print(
        f"Saved reconstructed MFT: "
        f"{path}"
    )


# ============================================================
# DIRECTORY PATHS
# ============================================================

def make_paths(records):

    cache = {}

    def path_for(n, stack=None):

        if n in cache:
            return cache[n]

        if stack is None:
            stack = set()

        if n in stack:

            return (
                f"_cycle_record_{n}"
            )

        stack.add(n)

        record = records.get(n)

        if record is None:

            return (
                f"_orphan_record_{n}"
            )

        fn = record.get(
            "preferred_name"
        )

        if fn is None:

            names = record.get(
                "file_names",
                []
            )

            if names:
                fn = names[0]

        if fn is None:

            name = (
                f"_record_{n}"
            )

            parent = None

        else:

            name = safe_name(
                fn["name"]
            )

            parent = fn["parent"]

        # NTFS root directory.
        if n == 5:

            cache[n] = ""
            return ""

        if parent is None:

            path = (
                "_orphan/" +
                name
            )

        elif parent == n:

            path = (
                "_cycle/" +
                name
            )

        else:

            parent_path = path_for(
                parent,
                stack
            )

            if parent_path:

                path = (
                    parent_path +
                    "/" +
                    name
                )

            else:

                path = name

        cache[n] = path

        return path

    for n in records:
        path_for(n)

    return cache


# ============================================================
# READ FILE FROM RUNLIST
# ============================================================

def recover_data(
    f,
    data,
    cluster_size
):

    size = data["size"]

    if (
        MAX_FILE_SIZE is not None and
        size > MAX_FILE_SIZE
    ):

        raise RuntimeError(
            f"file too large: "
            f"{size:,} bytes"
        )

    if data["resident"]:

        return data["data"]

    output = bytearray()

    remaining = size

    for run in data["runs"]:

        if remaining <= 0:
            break

        run_size = (
            run["length"] *
            cluster_size
        )

        amount = min(
            remaining,
            run_size
        )

        lcn = run["lcn"]

        if lcn is None:

            output.extend(
                b"\x00" * amount
            )

        else:

            offset = (
                lcn *
                cluster_size
            )

            f.seek(offset)

            chunk = f.read(
                amount
            )

            if len(chunk) != amount:

                raise IOError(
                    "Short read at "
                    f"LCN {lcn}"
                )

            output.extend(chunk)

        remaining -= amount

    return bytes(
        output[:size]
    )


# ============================================================
# RECOVER FILES
# ============================================================

def recover_files(
    records,
    boot
):

    print()
    print("=" * 70)
    print("RECOVERING FILES")
    print("=" * 70)

    paths = make_paths(
        records
    )

    results = []

    recovered = 0
    failed = 0

    with open(
        IMAGE,
        "rb"
    ) as f:

        for n in sorted(records):

            record = records[n]

            # Skip directories.
            if record["directory"]:
                continue

            datas = record["data"]

            if not datas:
                continue

            # Prefer unnamed $DATA.
            data = datas[0]

            # For now recover the first stream.
            # Named ADS streams are still reported.
            if len(datas) > 1:

                print(
                    f"[!] Record {n} "
                    f"has {len(datas)} data streams"
                )

            try:

                content = recover_data(
                    f,
                    data,
                    boot["cluster_size"]
                )

                path = paths.get(
                    n,
                    f"_record_{n}"
                )

                if not path:
                    continue

                output = (
                    FILES /
                    path
                )

                output.parent.mkdir(
                    parents=True,
                    exist_ok=True
                )

                # Avoid accidentally overwriting
                # a previous recovered file.
                if output.exists():

                    output = (
                        output.parent /
                        (
                            output.name +
                            f".record{n}"
                        )
                    )

                with open(
                    output,
                    "wb"
                ) as out:
                    out.write(content)

                digest = hashlib.sha256(
                    content
                ).hexdigest()

                filename = None

                if record[
                    "preferred_name"
                ]:

                    filename = record[
                        "preferred_name"
                    ]["name"]

                print(
                    f"[OK] "
                    f"{n:5d} "
                    f"{len(content):12,d} "
                    f"{record.get('source', '?'):4s} "
                    f"{path}"
                )

                results.append({
                    "record": n,
                    "sequence": record["sequence"],
                    "source": record.get(
                        "source"
                    ),
                    "name": filename,
                    "path": str(path),
                    "size": len(content),
                    "sha256": digest,
                    "resident": data[
                        "resident"
                    ],
                    "runs": data[
                        "runs"
                    ],
                })

                recovered += 1

            except Exception as e:

                print(
                    f"[FAIL] "
                    f"record {n}: "
                    f"{e}"
                )

                results.append({
                    "record": n,
                    "source": record.get(
                        "source"
                    ),
                    "error": str(e),
                })

                failed += 1

    print()
    print(
        f"Recovered files: "
        f"{recovered}"
    )

    print(
        f"Failed files   : "
        f"{failed}"
    )

    return results


# ============================================================
# SAVE METADATA
# ============================================================

def save_metadata(results):

    json_path = (
        OUT /
        "recovered_files.json"
    )

    with open(
        json_path,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            results,
            f,
            indent=2
        )

    csv_path = (
        OUT /
        "recovered_files.csv"
    )

    fields = [
        "record",
        "sequence",
        "source",
        "name",
        "path",
        "size",
        "sha256",
        "resident",
        "error",
    ]

    with open(
        csv_path,
        "w",
        encoding="utf-8",
        newline=""
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=fields,
            extrasaction="ignore"
        )

        writer.writeheader()

        writer.writerows(
            results
        )

    print(
        f"Metadata: {json_path}"
    )

    print(
        f"Metadata: {csv_path}"
    )


# ============================================================
# SHOW MFT
# ============================================================

def show_records(records):

    print()
    print("=" * 90)
    print("MFT RECORDS")
    print("=" * 90)

    print(
        f"{'REC':>6} "
        f"{'SEQ':>6} "
        f"{'ALLOC':>6} "
        f"{'DIR':>5} "
        f"{'SRC':>6} "
        f"NAME"
    )

    print("-" * 90)

    for n in sorted(records):

        r = records[n]

        fn = r.get(
            "preferred_name"
        )

        if fn:
            name = fn["name"]
        else:
            name = "<no filename>"

        print(
            f"{n:6d} "
            f"{r['sequence']:6d} "
            f"{str(r['allocated']):>6} "
            f"{str(r['directory']):>5} "
            f"{r.get('source', '?'):>6} "
            f"{name}"
        )


# ============================================================
# MAIN
# ============================================================

def main():

    print()
    print("#" * 70)
    print("# NTFS DAMAGED MFT RECOVERY")
    print("#" * 70)
    print()

    if not os.path.isfile(IMAGE):

        raise SystemExit(
            f"[!] {IMAGE} not found"
        )

    OUT.mkdir(
        exist_ok=True
    )

    FILES.mkdir(
        exist_ok=True
    )

    print(
        f"Image: {IMAGE}"
    )

    print(
        f"Size : "
        f"{os.path.getsize(IMAGE):,} bytes"
    )

    # --------------------------------------------------------
    # Boot sector
    # --------------------------------------------------------

    with open(
        IMAGE,
        "rb"
    ) as f:

        boot = parse_boot(f)

    # --------------------------------------------------------
    # MFT mirror
    # --------------------------------------------------------

    print("=" * 70)
    print("$MFT MIRROR")
    print("=" * 70)

    mirror_offset = (
        boot["mftmirr_lcn"] *
        boot["cluster_size"]
    )

    print(
        f"$MFTMirr offset: "
        f"0x{mirror_offset:x}"
    )

    mirror_records = {}

    with open(
        IMAGE,
        "rb"
    ) as f:

        for n in range(4):

            f.seek(
                mirror_offset +
                n * boot["record_size"]
            )

            raw = f.read(
                boot["record_size"]
            )

            parsed = parse_record(
                raw,
                n
            )

            if parsed:

                parsed["source"] = "MIRROR"

                mirror_records[n] = parsed

                fn = parsed.get(
                    "preferred_name"
                )

                name = (
                    fn["name"]
                    if fn else
                    "<no filename>"
                )

                print(
                    f"[+] Record {n}: "
                    f"{name}"
                )

            else:

                print(
                    f"[!] Record {n}: "
                    f"invalid"
                )

    # --------------------------------------------------------
    # Primary MFT
    # --------------------------------------------------------

    with open(
        IMAGE,
        "rb"
    ) as f:

        physical, expected_count = (
            read_physical_mft(
                f,
                boot
            )
        )

    # --------------------------------------------------------
    # If primary MFT record 0 is destroyed,
    # mirror record 0 can be used to recover
    # the MFT runlist.
    #
    # For the physical scan above, the boot-sector
    # MFT location was already enough to find it.
    #
    # We print the mirror $MFT runlist for verification.
    # --------------------------------------------------------

    if 0 in mirror_records:

        print()
        print(
            "=" * 70
        )
        print(
            "MFT RUNLIST FROM $MFT MIRROR"
        )
        print(
            "=" * 70
        )

        mft0 = mirror_records[0]

        for data in mft0["data"]:

            if not data["resident"]:

                print(
                    f"Size: "
                    f"{data['size']:,}"
                )

                for run in data["runs"]:

                    print(
                        f"  "
                        f"VCN={run['vcn']} "
                        f"LCN={run['lcn']} "
                        f"length={run['length']}"
                    )

    # --------------------------------------------------------
    # Search for xxd.
    # --------------------------------------------------------

    xxd = None

    if LOAD_ENTIRE_IMAGE:

        print()
        print(
            "Loading image for xxd search..."
        )

        with open(
            IMAGE,
            "rb"
        ) as f:

            image_data = f.read()

        xxd = find_xxd(
            image_data
        )

        del image_data

    # --------------------------------------------------------
    # Merge.
    # --------------------------------------------------------

    combined = merge_mft(
        physical,
        xxd,
        boot["record_size"]
    )

    # --------------------------------------------------------
    # Save MFT.
    # --------------------------------------------------------

    save_mft(
        combined,
        boot["record_size"]
    )

    # --------------------------------------------------------
    # Show records.
    # --------------------------------------------------------

    show_records(
        combined
    )

    # --------------------------------------------------------
    # Recover files.
    # --------------------------------------------------------

    results = recover_files(
        combined,
        boot
    )

    save_metadata(
        results
    )

    # --------------------------------------------------------
    # Done.
    # --------------------------------------------------------

    print()
    print("#" * 70)
    print("# RECOVERY COMPLETE")
    print("#" * 70)

    print()
    print(
        f"MFT     : "
        f"{OUT / 'MFT_recovered.bin'}"
    )

    print(
        f"Files   : "
        f"{FILES}"
    )

    print(
        f"CSV     : "
        f"{OUT / 'recovered_files.csv'}"
    )

    print(
        f"JSON    : "
        f"{OUT / 'recovered_files.json'}"
    )

    print()


if __name__ == "__main__":
    main()