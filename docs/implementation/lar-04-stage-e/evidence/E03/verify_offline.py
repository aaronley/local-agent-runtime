"""Offline E03 evidence: read-only PE normalization, archive input verification,
and a sanitized Windows dependency inventory. Run from E03 worktree root.
No binary modifications, installs, network, service starts, or credential reads."""
from pathlib import Path
import collections
import csv
import hashlib
import json
import re
import struct
import subprocess
import tomllib

ROOT = Path.cwd()
TARGETS = ("e03-clean-A", "e03-clean-B", "e03-trace-C", "e03-trace-D")
NAMES = ("webcodex-server.exe", "webcodex-runner.exe", "webcodex.exe")
EVIDENCE = ROOT / "docs/implementation/lar-04-stage-e/evidence/E03"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def pe_normalize(path):
    raw = path.read_bytes()
    b = bytearray(raw)
    pe = struct.unpack_from("<I", b, 60)[0]
    assert b[pe:pe+4] == b"PE\0\0"
    _, num, _, _, _, op, _ = struct.unpack_from("<HHIIIHH", b, pe+4)
    opt = pe+24
    assert struct.unpack_from("<H", b, opt)[0] == 0x20b
    assert struct.unpack_from("<I", b, opt+108)[0] >= 7
    drva, dsize = struct.unpack_from("<II", b, opt+112+6*8)
    sections = []
    for i in range(num):
        h = opt+op+i*40
        name = b[h:h+8].rstrip(b"\0").decode("ascii")
        vs, va, rs, rp = struct.unpack_from("<IIII", b, h+8)
        assert rp+rs <= len(b)
        sections.append((name, vs, va, rs, rp))
    def rva(r, n):
        for _, _, va, rs, rp in sections:
            if va <= r and r+n <= va+rs:
                return rp+r-va
        raise ValueError("unmapped RVA")
    masks = [("COFF timestamp", pe+8, 4), ("PE checksum", opt+64, 4)]
    assert dsize and dsize % 28 == 0
    doff = rva(drva, dsize)
    types = []
    for i in range(dsize//28):
        q = doff+28*i
        _, _, _, _, typ, size, addr, ptr = struct.unpack_from("<IIHHIIII", b, q)
        types.append(typ)
        masks.append(("debug timestamp", q+4, 4))
        if typ == 2:
            assert ptr == rva(addr, size)
            assert b[ptr:ptr+4] == b"RSDS" and size >= 25
            assert b[ptr+24:ptr+size].endswith(b"\0")
            masks.append(("CodeView GUID/age/PDB path", ptr+4, size-4))
    assert types.count(2) == 1
    for _, start, n in masks:
        assert 0 <= start <= start+n <= len(b)
        b[start:start+n] = b"\0"*n
    section_hashes = {name: sha(raw[rp:rp+rs]) for name, _, _, rs, rp in sections}
    return raw, bytes(b), masks, section_hashes

def verify_pe():
    for name in NAMES:
        normalized = []
        stable = []
        for target in TARGETS:
            raw, norm, masks, sections = pe_normalize(ROOT/"target"/target/"debug"/name)
            normalized.append(sha(norm))
            stable.append({k:v for k,v in sections.items() if k != ".rdata"})
            print(target, name, "raw="+sha(raw), "normalized="+sha(norm),
                  "masked_bytes="+str(sum(n for _,_,n in masks)))
        assert len(set(normalized)) == 1, name
        assert all(item == stable[0] for item in stable), name
        print(name, "NORMALIZED_EQUAL=True; OTHER_SECTION_HASHES_EQUAL=True")

def archive_members(path):
    data = path.read_bytes()
    assert data[:8] == b"!<arch>\n"
    pos, long, members = 8, b"", []
    while pos < len(data):
        h = data[pos:pos+60]
        assert len(h) == 60 and h[-2:] == bytes((96,10))
        label = h[:16].decode("ascii").rstrip()
        n = int(h[48:58].decode("ascii").strip())
        start, end = pos+60, pos+60+n
        assert end <= len(data)
        b = data[start:end]
        pos = end+n%2
        if label == "//":
            long = b
            continue
        if label in ("/","/SYM64/"):
            continue
        if label.startswith("/") and label[1:].isdigit():
            name = long[int(label[1:]):].split(b"\0",1)[0].split(b"\n",1)[0].rstrip(b"/").decode("utf-8")
        elif label.startswith("#1/"):
            count = int(label[3:])
            name, b = b[:count].rstrip(b"\0").decode("utf-8"), b[count:]
        else:
            name = label.rstrip("/")
        members.append((Path(name.replace("\\","/")).name, sha(b)))
    return collections.Counter(members)

def verify_archive_target(target):
    print("ARCHIVE_TARGET="+target)
    root = ROOT/"target"/target/"debug/build"
    total = 0
    for dep, count in (("aws-lc-sys",280),("zstd-sys",36)):
        logs = list(root.glob(dep+"-*/output"))
        assert len(logs) == 1, dep
        log = logs[0]
        out = log.parent/"out"
        expected = collections.Counter()
        for line in log.read_text(encoding="utf-8",errors="replace").splitlines():
            if "running:" not in line or not re.search(r"(?i)(?:lib\.exe|llvm-lib)",line):
                continue
            for quoted in re.findall(r'"(?:[^"\\]|\\.)*"',line):
                try:
                    value = json.loads(quoted)
                except ValueError:
                    continue
                assert not value.startswith("@"), "unresolved response file"
                if not value.lower().endswith((".obj",".o")):
                    continue
                p = Path(value)
                p = (p if p.is_absolute() else out/p).resolve()
                assert p.is_relative_to(out.resolve()) and p.is_file()
                expected[(p.name,sha(p.read_bytes()))] += 1
        assert sum(expected.values()) == count, dep
        archives = sorted(p for p in out.rglob("*") if p.is_file() and p.suffix.lower() in (".lib",".a"))
        assert len(archives) == 2, dep
        for archive in archives:
            assert archive_members(archive) == expected, archive.name
            total += 1
            print(archive.name,"EXACT_RECORDED_ARG_MEMBER_MATCH=True","members="+str(count))
    assert total == 4

def dependency_inventory():
    lock = tomllib.loads((ROOT/"Cargo.lock").read_text(encoding="utf-8"))
    packages = lock["package"]
    result = subprocess.run(["cargo","metadata","--locked","--offline","--format-version","1",
        "--filter-platform","x86_64-pc-windows-msvc"],capture_output=True,check=True)
    metadata = json.loads(result.stdout)
    # Output safe identity and declared license metadata only, never source URLs,
    # local paths, environment, dependency arguments or credentials.
    def source_kind(value):
        return str(value or "local").split("+",1)[0]
    index = collections.defaultdict(list)
    for package in packages:
        index[(package["name"],package["version"],source_kind(package.get("source")))].append(package)
    rows = []
    for package in metadata["packages"]:
        kind = source_kind(package.get("source"))
        matches = index[(package["name"],package["version"],kind)]
        checksum = matches[0].get("checksum","") if len(matches)==1 else ""
        rows.append((package["name"],package["version"],kind,package.get("license") or "",
                     bool(package.get("license_file")),len(matches),checksum))
    rows.sort()
    output = EVIDENCE/"windows-dependency-inventory.csv"
    with output.open("w",encoding="utf-8",newline="") as f:
        writer = csv.writer(f,lineterminator="\n")
        writer.writerow(("name","version","source_kind","declared_license","license_file_present","lock_match_count","lock_checksum"))
        writer.writerows(rows)
    print("WINDOWS_METADATA_PACKAGES="+str(len(rows)),
          "AMBIGUOUS_LOCK_MATCHES="+str(sum(row[5]!=1 for row in rows)),
          "INVENTORY_SHA256="+sha(output.read_bytes()))

if __name__ == "__main__":
    assert subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip() == "a83d4ebcbffeaa75264b2e522ed2ae05f0343bd1"
    subprocess.check_call(["git","diff","--quiet","HEAD"])
    verify_pe()
    for target in ("e03-trace-C","e03-trace-D"):
        verify_archive_target(target)
    dependency_inventory()
