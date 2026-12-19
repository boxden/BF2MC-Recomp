#!/usr/bin/env python3
"""Bulk unpacker for every container/codec format with a BF2MC parser.

The input is the tree produced by tools/scripts/xiso.py + viv.py/ark.py.
Every extracted file is classified by magic/extension and handled by the
matching parser module or CLI:

  .cat        -> cats/<id>_<name>/<index>_<entry>     (raw payloads)
  XETQ .sux   -> textures/.../*.png                   (mip 0, RGBA)
  DDS .sux    -> dds/.../*.dds                        (raw payload)
  .sdt        -> audio/sdt/.../<record>.wav            (Xbox ADPCM -> PCM16)
                 audio/sdt/.../<record>.raw            (codecs without a decoder)
  .mus        -> audio/mus/.../groups/<group>.wav      (GSTR codec 0x0A -> PCM16)
                 audio/mus/.../groups/<group>.wav      (PT codec 0x17: MPEG-1 Layer III -> PCM16, EV-0118)
                 audio/mus/.../records/<record>.raw    (BNKl bodies, codec 0x0A)
  .ais        -> ai/.../{tree.json,graphs/*.bin}      (Kaim tree + Kynogon graphs)
  .mad/.asf   -> media/mad/.../{frames/*.bin,audio/stream.wav} (video raw, audio PCM16)
  .xmv        -> media/xmv/.../{video.avi,audio/trackNN.wav} (playable remux)
  .xwb        -> audio/xwb/.../*.wav                  (tool CLI)
  .xpr        -> textures/xpr/...                     (tool CLI)
  .xbx        -> textures/xpr/...  (when magic is XPR0) (tool CLI)
  .med        -> med/.../                             (tool CLI)
  .loc/.sfn/.pus/.dtp/.mxr/.lnd/.xsb/.xmv -> dumps/...
  .pak        -> maps/pak/.../*.map                   (1024x1024 bytes)

Files without a parser stay untouched in the input tree and are listed in
reports/unsupported.json. Usage:

  python tools/scripts/unpack_formats.py plan
  python tools/scripts/unpack_formats.py all
  python tools/scripts/unpack_formats.py cats --limit 5
  python tools/scripts/unpack_formats.py verify

Default inputs: assets/iso_archives, iso-decompile/media,
iso-decompile/bf2mc_mp. Default output: assets/iso_formats.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import cat as catmod
import adpcm as adpcmmod
import ais as aismod
import mad as madmod
import mus as musmod
import scdl as scdlmod
import sdt as sdtmod
import xetq as xetqmod
import xmv as xmvmod

DEFAULT_INPUTS = ("assets/iso_archives", "iso-decompile/media", "iso-decompile/bf2mc_mp")
DEFAULT_OUT = "assets/iso_formats"
INVALID = '<>:"/\\|?*'
RESERVED = {"CON", "PRN", "AUX", "NUL",
            *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
HANDLED = {".cat", ".sux", ".sdt", ".mus", ".mad", ".asf", ".med", ".xwb",
           ".xpr", ".xbx", ".loc", ".sfn", ".pus", ".hdt", ".dtp", ".mxr",
           ".lnd", ".xsb", ".xmv", ".pak", ".ais", ".viv", ".ark"}
LEAF = {".txt", ".ini", ".inf", ".map", ".mat", ".bin", ".raw", ".tga", ".dds",
        ".brs", ".xps", ".xvs", ".stf", ".stp", ".sfx", ".sps", ".spe", ".spt",
        ".sem", ".msf", ".flw", ".dif", ".ike", ".mpi", ".swf"}
LIMIT = 0


def take(items):
    return items[:LIMIT] if LIMIT else items


def sanitize(value, limit=100):
    out = "".join("_" if (c in INVALID or ord(c) < 32) else c for c in value)
    out = out.strip().rstrip(" .")
    if not out:
        out = "_"
    if out.split(".")[0].upper() in RESERVED:
        out = "_" + out
    if len(out) > limit:
        stem, ext = os.path.splitext(out)
        digest = hashlib.sha1(out.encode("utf-8", "surrogateescape")).hexdigest()[:8]
        out = stem[:max(1, limit - len(ext) - 9)] + "_" + digest + ext
    return out


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def write_bytes(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path.stat().st_size, sha256_bytes(data)


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def append_jsonl(handle, obj):
    handle.write(json.dumps(obj, ensure_ascii=False) + "\n")


def allocate_path(target, used):
    key = str(target).casefold()
    if key not in used:
        used.add(key)
        return target
    number = 2
    while True:
        stem, ext = os.path.splitext(target.name)
        candidate = target.with_name(f"{stem}~{number}{ext}")
        key = str(candidate).casefold()
        if key not in used:
            used.add(key)
            return candidate
        number += 1


def load_jsonl(path):
    if not path.is_file():
        return []
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def iter_input_files(inputs, out):
    seen = set()
    out_res = out.resolve()
    for item in inputs:
        path = Path(item)
        candidates = [path] if path.is_file() else sorted(path.rglob("*"))
        for candidate in candidates:
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if resolved == out_res or out_res in resolved.parents:
                continue
            if resolved in seen:
                continue
            seen.add(resolved)
            yield candidate


def source_parts(path, inputs):
    for base in inputs:
        base = Path(base)
        if base.is_file() and path.resolve() == base.resolve():
            return path.parent.name or "file", Path(path.name)
        if base.is_dir():
            try:
                return base.name, path.resolve().relative_to(base.resolve())
            except ValueError:
                pass
    return "external", Path(path.name)


def run_tool(tool, args, check=True):
    cmd = [sys.executable, str(TOOLS / f"{tool}.py"), *map(str, args)]
    result = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if check and result.returncode:
        raise RuntimeError(f"{tool} {' '.join(map(str, args))}: {result.stderr.strip()}")
    return result


def cat_files(inputs, out):
    return sorted(p for p in iter_input_files(inputs, out) if p.suffix.lower() == ".cat")


def stage_cats(inputs, out):
    rows = []
    stats = {"catalogs": 0, "empty": 0, "material": 0, "records": 0, "bytes": 0, "errors": []}
    catalog_manifest = []
    cat_list = take(cat_files(inputs, out))
    with (out / "manifest_cats.jsonl").open("w", encoding="utf-8") as stream:
        for cat_id, path in enumerate(cat_list):
            blob = path.read_bytes()
            base, rel = source_parts(path, inputs)
            if not blob:
                stats["empty"] += 1
                catalog_manifest.append({"source": str(path), "status": "empty"})
                continue
            try:
                catalog = catmod.Cat(blob, str(path))
            except catmod.CatError as error:
                stats["errors"].append(str(error))
                catalog_manifest.append({"source": str(path), "status": "error", "error": str(error)})
                continue
            stats["catalogs"] += 1
            if catalog.layout == "material":
                stats["material"] += 1
            cat_dir = out / "cats" / f"{cat_id:04d}_{sanitize(path.stem, 40)}"
            for index, entry in enumerate(catalog.entries):
                payload = catalog.payload(entry)
                name = entry.name.replace("\\", "/")
                leaf = name.split("/")[-1]
                base, _, group = leaf.partition(":")
                stem, ext = os.path.splitext(base)
                if not ext:
                    ext = ".bin"
                parts = [f"{index:05d}", sanitize(stem, 100)]
                if group:
                    parts.append(sanitize(group, 40))
                filename = "_".join(parts) + sanitize(ext, 12)
                target = cat_dir / filename
                size, digest = write_bytes(target, payload)
                kind = catmod._payload_kind(payload)
                record = {"source": str(path), "base": base, "cat_rel": rel.as_posix(),
                          "catalog": str(cat_dir.relative_to(out)), "index": index,
                          "name": entry.name, "path": str(target.relative_to(out)),
                          "size": size, "sha256": digest, "kind": kind}
                append_jsonl(stream, record)
                rows.append(record)
                stats["records"] += 1
                stats["bytes"] += len(payload)
            catalog_manifest.append({"source": str(path), "base": base,
                                     "cat_rel": rel.as_posix(), "layout": catalog.layout,
                                     "records": len(catalog.entries),
                                     "catalog": str(cat_dir.relative_to(out))})
    write_json(out / "reports" / "cats.json", {"stats": stats, "catalogs": catalog_manifest})
    print(f"cats: {stats['catalogs']} parsed, {stats['empty']} empty, "
          f"{stats['material']} material, {stats['records']} records, {stats['bytes']} bytes")
    return stats


def top_texture_sources(inputs, out):
    return [p for p in iter_input_files(inputs, out) if p.suffix.lower() == ".sux"]


def stage_textures(inputs, out):
    stats = {"xetq": 0, "png": 0, "dds": 0, "raw_unknown": 0, "errors": [],
             "png_bytes": 0, "unsupported_formats": {}}
    from PIL import Image
    records = load_jsonl(out / "manifest_cats.jsonl")
    work = []
    for path in take(top_texture_sources(inputs, out)):
        base, rel = source_parts(path, inputs)
        work.append((path, "top", f"top/{base}/{rel.with_suffix('').as_posix()}", rel))
    for row in records:
        if row.get("kind") in ("XETQ texture", "DDS texture"):
            rel = Path(row["path"])
            work.append((out / rel, "cat", f"cat/{Path(row['catalog']).name}/{rel.stem}", rel))
    with (out / "manifest_textures.jsonl").open("w", encoding="utf-8") as stream:
        for source, scope, label, rel in take(work):
            blob = source.read_bytes()
            digest = sha256_bytes(blob)
            if blob[:4] == b"DDS ":
                target = out / "dds" / f"{label}.dds"
                size, out_digest = write_bytes(target, blob)
                append_jsonl(stream, {"source": str(source), "status": "dds", "path":
                                      str(target.relative_to(out)), "size": size,
                                      "sha256": out_digest, "source_sha256": digest})
                stats["dds"] += 1
                continue
            if blob[:4] != b"XETQ":
                stats["raw_unknown"] += 1
                append_jsonl(stream, {"source": str(source), "status": "not-xetq"})
                continue
            try:
                texture = xetqmod.Xetq(blob, str(source))
            except xetqmod.XetqError as error:
                stats["raw_unknown"] += 1
                status = "unsupported-format" if "unknown format" in str(error) else "error"
                if status == "error":
                    stats["errors"].append(str(error))
                format_id = int.from_bytes(blob[0x14:0x18], "little") >> 16
                stats["unsupported_formats"][str(format_id)] = \
                    stats["unsupported_formats"].get(str(format_id), 0) + 1
                append_jsonl(stream, {"source": str(source), "status": status,
                                      "format_id": format_id, "sha256": digest})
                continue
            width, height, _, _ = texture.mips[0]
            rgba = texture.linear_level(0)
            target = out / "textures" / f"{label}.png"
            target.parent.mkdir(parents=True, exist_ok=True)
            image = Image.frombytes("RGBA", (width, height), rgba)
            image.save(target, compress_level=1)
            size = target.stat().st_size
            out_digest = hashlib.sha256(target.read_bytes()).hexdigest()
            append_jsonl(stream, {"source": str(source), "status": "png",
                                  "path": str(target.relative_to(out)), "size": size,
                                  "sha256": out_digest, "source_sha256": digest,
                                  "format": texture.format_name, "width": width,
                                  "height": height, "kind": texture.kind})
            stats["xetq"] += 1
            stats["png"] += 1
            stats["png_bytes"] += size
    write_json(out / "reports" / "textures.json", stats)
    print(f"textures: {stats['xetq']} XETQ -> PNG, {stats['dds']} DDS, "
          f"{stats['raw_unknown']} raw/unsupported, {stats['png_bytes']} png bytes")
    return stats


def stage_audio(inputs, out):
    stats = {"bnkl_banks": 0, "chunk_banks": 0, "records": 0, "wav": 0, "raw": 0,
             "chunks": 0,
             "bytes": 0, "mus_files": 0, "mus_groups": 0, "mus_wav": 0,
             "mus_streams": 0, "mus_records": 0, "mus_bytes": 0, "errors": []}
    with (out / "manifest_audio.jsonl").open("w", encoding="utf-8") as stream:
        for path in take([p for p in iter_input_files(inputs, out)
                          if p.suffix.lower() in (".sdt", ".mus")]):
            base, rel = source_parts(path, inputs)
            if path.suffix.lower() == ".mus":
                target_dir = out / "audio" / "mus" / base / rel.with_suffix("")
                try:
                    run_tool("mus", ["extract", path, target_dir])
                    bundle = json.loads((target_dir / "manifest.json")
                                        .read_text(encoding="utf-8"))
                except (RuntimeError, OSError, ValueError) as error:
                    stats["errors"].append(f"{path}: {error}")
                    continue
                stats["mus_files"] += 1
                if bundle["kind"] == "bnkl":
                    for record in bundle["bnkl"]["records"]:
                        target = target_dir / record["file"]
                        append_jsonl(stream, {
                            "source": str(path), "status": "mus", "kind": "record",
                            "local": record["file"], "path":
                            str(target.relative_to(out)), "size": record["size"],
                            "sha256": record["sha256"], "samples": record["samples"],
                            "rate": record["rate"], "channels": record["channels"],
                            "codec": record["codec"], "layout": "BNKl"})
                        stats["mus_records"] += 1
                        stats["mus_bytes"] += record["size"]
                else:
                    stats["mus_groups"] += len(bundle["groups"])
                    for group in bundle["groups"]:
                        item = group["output"]
                        if item is None:
                            stats["errors"].append(
                                f"{path}: group {group['index']} has no output")
                            continue
                        target = target_dir / item["file"]
                        row = {"source": str(path), "status": "mus",
                               "kind": item["kind"], "local": item["file"],
                               "path": str(target.relative_to(out)),
                               "size": item["size"], "sha256": item["sha256"],
                               "group": group["index"], "layout": group["layout"],
                               "codec": group["codec"],
                               "sample_rate": group["sample_rate"],
                               "samples": group["samples"],
                               "interleaved": group["interleaved"]}
                        if item["kind"] == "wav":
                            row["rate"] = group["sample_rate"]
                            row["channels"] = group["channels"]
                            stats["mus_wav"] += 1
                        else:
                            row["channel"] = item["channel"]
                            stats["mus_streams"] += 1
                        append_jsonl(stream, row)
                        stats["mus_bytes"] += item["size"]
                continue
            blob = path.read_bytes()
            try:
                bank = sdtmod.Sdt(blob, str(path))
            except sdtmod.SdtError as error:
                stats["errors"].append(str(error))
                continue
            target_dir = out / "audio" / "sdt" / base / rel.with_suffix("")
            if bank.kind == "bnkl":
                stats["bnkl_banks"] += 1
                for record in bank.records:
                    wav, reason = bank.sound_wav(record["index"])
                    kind = "wav" if wav is not None else "raw"
                    data = wav if wav is not None else bank.sound_payload(record["index"])
                    if data is None:
                        continue
                    target = target_dir / f"{record['index']:05d}.{kind}"
                    size, digest = write_bytes(target, data)
                    append_jsonl(stream, {"source": str(path), "status": "bnkl",
                                          "record": record["index"], "kind": kind,
                                          "path":
                                          str(target.relative_to(out)), "size": size,
                                          "sha256": digest, "samples": record["samples"],
                                          "rate": record["rate"], "channels": record["channels"],
                                          "codec": record["codec"], "reason": reason,
                                          "offset2": record["offset2"]})
                    stats["records"] += 1
                    stats[kind] = stats.get(kind, 0) + 1
                    stats["bytes"] += size
            else:
                stats["chunk_banks"] += 1
                entries = sorted(bank.entries, key=lambda item: item["offset"])
                for index, entry in enumerate(entries):
                    end = entries[index + 1]["offset"] if index + 1 < len(entries) else len(blob)
                    data = blob[entry["offset"]:end]
                    target = target_dir / "chunks" / f"{entry['index']:05d}.bin"
                    size, digest = write_bytes(target, data)
                    append_jsonl(stream, {"source": str(path), "status": "chunk",
                                          "index": entry["index"], "path":
                                          str(target.relative_to(out)), "size": size,
                                          "sha256": digest, "duration_ms": entry["duration_ms"]})
                    stats["chunks"] += 1
                    stats["bytes"] += size
    write_json(out / "reports" / "audio.json", stats)
    print(f"audio: {stats['bnkl_banks']} BNKl banks / {stats['records']} sounds "
          f"({stats['wav']} WAV, {stats['raw']} raw), "
          f"{stats['chunk_banks']} chunk banks / {stats['chunks']} chunks, "
          f"{stats['bytes']} bytes; mus: {stats['mus_files']} files / "
          f"{stats['mus_groups']} groups / {stats['mus_wav']} WAV + "
          f"{stats['mus_streams']} raw streams + {stats['mus_records']} records, "
          f"{stats['mus_bytes']} bytes")
    return stats


def stage_ai(inputs, out):
    stats = {"files": 0, "containers": 0, "attributes": 0, "blobs": 0,
             "bytes": 0, "errors": []}
    used_targets = set()
    with (out / "manifest_ai.jsonl").open("w", encoding="utf-8") as stream:
        for path in take([p for p in iter_input_files(inputs, out)
                          if p.suffix.lower() == ".ais"]):
            base, rel = source_parts(path, inputs)
            target_dir = allocate_path(out / "ai" / base / rel.with_suffix(""),
                                       used_targets)
            try:
                run_tool("ais", ["extract", path, target_dir])
                bundle = json.loads((target_dir / "manifest.json")
                                    .read_text(encoding="utf-8"))
            except (RuntimeError, OSError, ValueError) as error:
                stats["errors"].append(f"{path}: {error}")
                continue
            counters = bundle["stats"]
            stats["files"] += 1
            stats["containers"] += counters["containers"]
            stats["attributes"] += counters["attrs"]
            append_jsonl(stream, {"source": str(path), "status": "ais-tree",
                                  "local": "tree.json",
                                  "path": str((target_dir / "tree.json").relative_to(out)),
                                  "size": (target_dir / "tree.json").stat().st_size,
                                  "containers": counters["containers"],
                                  "attributes": counters["attrs"],
                                  "blobs": counters["blobs"],
                                  "root": counters["root"],
                                  "root_class": counters["root_class"]})
            for item in bundle["blobs"]:
                target = target_dir / item["file"]
                append_jsonl(stream, {"source": str(path), "status": "ais-blob",
                                      "local": item["file"],
                                      "path": str(target.relative_to(out)),
                                      "size": item["size"], "sha256": item["sha256"],
                                      "offset": item["offset"],
                                      "tree_path": item["path"],
                                      "marker": item["marker"]})
                stats["blobs"] += 1
                stats["bytes"] += item["size"]
    write_json(out / "reports" / "ai.json", stats)
    print(f"ai: {stats['files']} .ais / {stats['containers']} containers / "
          f"{stats['attributes']} attributes, {stats['blobs']} Kynogon blobs "
          f"({stats['bytes']} bytes)")
    return stats


def stage_media(inputs, out):
    stats = {"mad": 0, "frames": 0, "frame_bytes": 0, "mad_wav": 0,
             "mad_wav_bytes": 0, "mad_undecoded": 0, "xwb": 0, "wav": 0,
             "xpr": 0, "xmv": 0,
             "xmv_frames": 0, "xmv_avi": 0, "xmv_audio": 0, "errors": []}
    media_manifest = []
    media_stream = (out / "manifest_media.jsonl").open("w", encoding="utf-8")
    used_targets = set()
    for path in take(list(iter_input_files(inputs, out))):
        suffix = path.suffix.lower()
        base, rel = source_parts(path, inputs)
        if suffix in (".mad", ".asf"):
            blob = path.read_bytes()
            try:
                media = madmod.Mad(blob, str(path))
            except madmod.MadError as error:
                stats["errors"].append(str(error))
                continue
            target_dir = allocate_path(out / "media" / "mad" / base / rel.with_suffix(""),
                                       used_targets)
            frame_dir = target_dir / "frames"
            audio_dir = target_dir / "audio"
            manifest = {"source": str(path), "size": len(blob), "frames": [], "audio": []}
            for index, frame in enumerate(media.video):
                frame_dir.mkdir(parents=True, exist_ok=True)
                name = f"{index:05d}_{frame.kind}.bin"
                size, digest = write_bytes(frame_dir / name, frame.payload)
                manifest["frames"].append({"index": index, "kind": frame.kind,
                                           "size": size, "sha256": digest,
                                           "file": f"frames/{name}"})
                stats["frames"] += 1
                stats["frame_bytes"] += size
            if media.scdl:
                if audio_dir.is_dir():
                    shutil.rmtree(audio_dir)
                audio_dir.mkdir(parents=True, exist_ok=True)
                try:
                    wav = media.audio_wav()
                    size, digest = write_bytes(audio_dir / "stream.wav", wav)
                    entry = {"kind": "wav", "status": "ok",
                             "files": [{"file": "audio/stream.wav", "size": size,
                                        "sha256": digest}],
                             "codec": media.schl.codec_field,
                             "channels": media.schl.channels,
                             "sample_rate": media.schl.sample_rate,
                             "samples": media.total_samples,
                             "blocks": len(media.scdl)}
                    stats["mad_wav"] += 1
                    stats["mad_wav_bytes"] += size
                except (madmod.MadError, scdlmod.ScdlError) as error:
                    entry = {"kind": "wav", "files": [],
                             "status": f"not decoded: {error}",
                             "codec": media.schl.codec_field if media.schl else None,
                             "channels": media.schl.channels if media.schl else 0,
                             "blocks": len(media.scdl)}
                    stats["mad_undecoded"] += 1
                    stats["errors"].append(f"{path}: {entry['status']}")
                manifest["audio"].append(entry)
            write_json(target_dir / "manifest.json", manifest)
            item = {"source": str(path), "type": "mad",
                    "path": str(target_dir.relative_to(out)),
                    "frames": len(manifest["frames"]),
                    "audio": len(manifest["audio"])}
            media_manifest.append(item)
            append_jsonl(media_stream, item)
            stats["mad"] += 1
        elif suffix == ".xwb":
            target_dir = allocate_path(out / "audio" / "xwb" / base / rel.with_suffix(""),
                                       used_targets)
            try:
                result = run_tool("xwb", ["extract", path, target_dir])
            except RuntimeError as error:
                stats["errors"].append(str(error))
                continue
            count = len(list(target_dir.glob("*.wav")))
            stats["xwb"] += 1
            stats["wav"] += count
            item = {"source": str(path), "type": "xwb",
                    "path": str(target_dir.relative_to(out)), "waves": count}
            media_manifest.append(item)
            append_jsonl(media_stream, item)
        elif suffix == ".xmv":
            target_dir = allocate_path(out / "media" / "xmv" / base / rel.with_suffix(""),
                                       used_targets)
            try:
                run_tool("xmv", ["extract", path, target_dir])
            except RuntimeError as error:
                stats["errors"].append(str(error))
                continue
            manifest = json.loads((target_dir / "manifest.json").read_text(encoding="utf-8"))
            video = manifest["video"]
            waves = [item for item in manifest["audio"] if item.get("kind") == "wav"]
            stats["xmv"] += 1
            stats["xmv_frames"] += video["frames"] if video else 0
            stats["xmv_avi"] += 1 if video else 0
            stats["xmv_audio"] += len(waves)
            item = {"source": str(path), "type": "xmv",
                    "path": str(target_dir.relative_to(out)),
                    "video": video, "audio": manifest["audio"]}
            media_manifest.append(item)
            append_jsonl(media_stream, item)
        elif suffix == ".xpr" or (suffix == ".xbx" and path.read_bytes()[:4] == b"XPR0"):
            target_dir = allocate_path(out / "textures" / "xpr" / rel.with_suffix(""),
                                       used_targets)
            try:
                run_tool("xpr0", ["extract", path, target_dir])
            except RuntimeError as error:
                stats["errors"].append(str(error))
                continue
            stats["xpr"] += 1
            item = {"source": str(path), "type": "xpr",
                    "path": str(target_dir.relative_to(out)),
                    "files": len(list(target_dir.iterdir()))}
            media_manifest.append(item)
            append_jsonl(media_stream, item)
    media_stream.close()
    write_json(out / "reports" / "media.json", {"stats": stats, "items": media_manifest})
    print(f"media: {stats['mad']} MAD/ASF ({stats['frames']} frames, "
          f"{stats['mad_wav']} audio WAV, {stats['mad_undecoded']} not decoded), "
          f"{stats['xwb']} XWB -> "
          f"{stats['wav']} WAV, {stats['xpr']} XPR0, {stats['xmv']} XMV -> "
          f"{stats['xmv_avi']} AVI ({stats['xmv_frames']} frames) + "
          f"{stats['xmv_audio']} WAV")
    return stats


def stage_med(inputs, out):
    stats = {"files": 0, "errors": []}
    records = load_jsonl(out / "manifest_cats.jsonl")
    work = [(p, "top", *source_parts(p, inputs)) for p in iter_input_files(inputs, out)
            if p.suffix.lower() == ".med"]
    for row in records:
        if row.get("kind") == "Meme object" or row["path"].lower().endswith(".med"):
            work.append((out / row["path"], "cat", "cat", Path(row["path"])))
    items = []
    for source, scope, base, rel in take(work):
        if not source.is_file():
            continue
        if scope == "top":
            target = out / "med" / base / rel.with_suffix("")
        else:
            target = out / "med" / "cat" / rel.with_suffix("")
        try:
            result = run_tool("med", ["extract", source, target])
        except RuntimeError as error:
            stats["errors"].append(str(error))
            continue
        (target / "extract.log").write_text(result.stdout, encoding="utf-8")
        stats["files"] += 1
        items.append({"source": str(source), "path": str(target.relative_to(out)),
                      "files": len(list(target.iterdir()))})
    write_json(out / "reports" / "med.json", {"stats": stats, "items": items})
    print(f"med: {stats['files']} files, {len(stats['errors'])} errors")
    return stats


DUMP_COMMANDS = {
    ".loc": ("loc", ["dump"]),
    ".sfn": ("sfn", ["dump"]),
    ".pus": ("pus", ["decode", "--format", "text"]),
    ".dtp": ("dtp", ["list"]),
    ".mxr": ("mxr", ["tree"]),
    ".lnd": ("lnd", ["info"]),
    ".xsb": ("xsb", ["list"]),
    ".xmv": ("xmv", ["info"]),
}


def stage_dumps(inputs, out):
    stats = {"dumps": 0, "pak_maps": 0, "errors": []}
    work = [(p, "top", *source_parts(p, inputs)) for p in iter_input_files(inputs, out)
            if p.suffix.lower() in (set(DUMP_COMMANDS) | {".pak"})]
    records = load_jsonl(out / "manifest_cats.jsonl")
    for row in records:
        rel = Path(row["path"])
        if rel.suffix.lower() in (set(DUMP_COMMANDS) | {".pak"}):
            work.append((out / rel, "cat", "", rel))
    for source, scope, base, rel in take(work):
        suffix = source.suffix.lower()
        if suffix == ".pak":
            target = out / "maps" / "pak" / scope / (base if scope == "top" else "") / \
                rel.with_suffix(".map")
            try:
                run_tool("pak", ["export", source, "--out", target])
            except RuntimeError as error:
                stats["errors"].append(str(error))
                continue
            stats["pak_maps"] += 1
            continue
        tool, args = DUMP_COMMANDS[suffix]
        extra = []
        if suffix == ".pus":
            sibling = source.with_name("language.hdt")
            if sibling.is_file():
                extra = ["--hdt", sibling]
        try:
            if suffix == ".mxr":
                first = run_tool("mxr", ["info", source])
                second = run_tool("mxr", ["tree", source])
                third = run_tool("mxr", ["names", source])
                output = first.stdout + second.stdout + third.stdout
            else:
                result = run_tool(tool, [*args[:1], source, *args[1:], *extra])
                output = result.stdout
        except RuntimeError as error:
            stats["errors"].append(str(error))
            continue
        target = out / "dumps" / suffix[1:] / scope / (base if scope == "top" else "") / \
            rel.with_suffix(".txt")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(output, encoding="utf-8")
        stats["dumps"] += 1
    write_json(out / "reports" / "dumps.json", stats)
    print(f"dumps: {stats['dumps']} text reports, {stats['pak_maps']} pak maps, "
          f"{len(stats['errors'])} errors")
    return stats


def stage_inventory(inputs, out):
    counts = {}
    examples = {}
    for path in iter_input_files(inputs, out):
        ext = path.suffix.lower() or "<none>"
        item = counts.setdefault(ext, {"files": 0, "bytes": 0})
        item["files"] += 1
        item["bytes"] += path.stat().st_size
        examples.setdefault(ext, str(path))
    supported = HANDLED | LEAF
    unsupported = {ext: {**value, "example": examples[ext]}
                   for ext, value in counts.items() if ext not in supported}
    payload = {"extensions": counts, "supported": sorted(supported),
               "unsupported": unsupported}
    write_json(out / "reports" / "inventory.json", payload)
    print(f"inventory: {len(counts)} extensions, {len(unsupported)} without parser")
    for ext, value in sorted(unsupported.items(), key=lambda item: -item[1]["bytes"])[:12]:
        print(f"  {ext:8} {value['files']:5} files {value['bytes']:12} bytes")
    return payload


def stage_verify(out):
    stats = {"cats": 0, "textures": 0, "audio": 0, "mus": 0, "ai": 0, "media": 0,
             "mad_audio": 0, "mad_undecoded": [], "med": 0, "dumps": 0,
             "failures": []}
    for row in load_jsonl(out / "manifest_cats.jsonl"):
        path = out / row["path"]
        if not path.is_file():
            stats["failures"].append(f"missing {path}")
            continue
        data = path.read_bytes()
        if len(data) != row["size"] or sha256_bytes(data) != row["sha256"]:
            stats["failures"].append(f"cat payload mismatch {path}")
        stats["cats"] += 1
    cat_rows = {}
    for row in load_jsonl(out / "manifest_cats.jsonl"):
        cat_rows[(row["source"], row["index"])] = row
    for source in sorted({key[0] for key in cat_rows}):
        path = Path(source)
        if not path.is_file():
            stats["failures"].append(f"missing cat source {path}")
            continue
        try:
            catalog = catmod.Cat(path.read_bytes(), source)
        except catmod.CatError as error:
            stats["failures"].append(str(error))
            continue
        for index, entry in enumerate(catalog.entries):
            row = cat_rows.get((source, index))
            if row is None:
                stats["failures"].append(f"unlisted cat record {source}:{index}")
                continue
            payload = catalog.payload(entry)
            if len(payload) != row["size"] or sha256_bytes(payload) != row["sha256"]:
                stats["failures"].append(f"cat source mismatch {source}:{index}")
    for row in load_jsonl(out / "manifest_textures.jsonl"):
        if row.get("status") != "png":
            continue
        path = out / row["path"]
        if not path.is_file():
            stats["failures"].append(f"missing {path}")
            continue
        data = path.read_bytes()
        if data[:8] != b"\x89PNG\r\n\x1a\n" or len(data) != row["size"]:
            stats["failures"].append(f"png mismatch {path}")
            continue
        import struct
        width, height = struct.unpack(">II", data[16:24])
        if (width, height) != (row["width"], row["height"]):
            stats["failures"].append(f"png size mismatch {path}")
        stats["textures"] += 1
    for row in load_jsonl(out / "manifest_audio.jsonl"):
        path = out / row["path"]
        if not path.is_file() or path.stat().st_size != row["size"]:
            stats["failures"].append(f"audio mismatch {path}")
            continue
        data = path.read_bytes()
        if sha256_bytes(data) != row["sha256"]:
            stats["failures"].append(f"audio sha mismatch {path}")
        fields = adpcmmod.wav_fields(data) if row.get("kind") == "wav" else None
        if row.get("kind") == "wav" and fields is None:
            stats["failures"].append(f"not a PCM16 WAV {path}")
        elif fields and (fields["rate"], fields["channels"]) != \
                (row["rate"], row["channels"] or 1):
            stats["failures"].append(f"wav header {path}: {fields['rate']}/"
                                     f"{fields['channels']} != {row['rate']}/"
                                     f"{row['channels']}")
        if row.get("status") == "bnkl" and row.get("samples"):
            if row["size"] == 0:
                stats["failures"].append(f"empty bnkl span {path}")
            elif row.get("codec") == 0x14:
                blocks = (row["samples"] + 63) // 64
                if row["kind"] == "wav":
                    if fields and fields["samples"] < adpcmmod.SAMPLES_PER_BLOCK * blocks:
                        stats["failures"].append(
                            f"short wav {path}: {fields['samples']} samples < "
                            f"{adpcmmod.SAMPLES_PER_BLOCK * blocks} for {blocks} blocks")
                else:
                    expected = adpcmmod.BLOCK * blocks * (row.get("channels") or 1)
                    if row["size"] < expected:
                        stats["failures"].append(f"short bnkl span {path}: {row['size']} "
                                                 f"< {expected} bytes for "
                                                 f"{row['samples']} samples")
        if row.get("status") == "mus" and row["size"] == 0:
            stats["failures"].append(f"empty mus output {path}")
        if row.get("status") == "mus" and row["kind"] == "wav" and fields:
            if fields["samples"] != row["samples"]:
                stats["failures"].append(f"mus wav {path}: {fields['samples']} "
                                         f"samples != {row['samples']}")
            if row["size"] != 44 + 2 * row["channels"] * row["samples"]:
                stats["failures"].append(f"mus wav {path}: size != PCM16 body")
        stats["audio"] += 1
    mus_rows = {}
    for row in load_jsonl(out / "manifest_audio.jsonl"):
        if row.get("status") == "mus":
            mus_rows.setdefault(row["source"], []).append(row)
    for source, rows in mus_rows.items():
        path = Path(source)
        if not path.is_file():
            stats["failures"].append(f"missing mus source {path}")
            continue
        try:
            media = musmod.Mus(path.read_bytes(), source)
        except (musmod.MusError, sdtmod.SdtError) as error:
            stats["failures"].append(f"mus source {source}: {error}")
            continue
        expected = {item["name"]: item["size"] for item in media.outputs()}
        actual = {row["local"]: row["size"] for row in rows}
        if expected != actual:
            stats["failures"].append(f"mus outputs mismatch {source}")
        problems = media.problems()
        if problems:
            stats["failures"].append(f"mus structure {source}: {problems[0]}")
        stats["mus"] += 1
    ai_rows = {}
    for row in load_jsonl(out / "manifest_ai.jsonl"):
        path = out / row["path"]
        if row["status"] == "ais-tree":
            if not path.is_file() or path.stat().st_size != row["size"]:
                stats["failures"].append(f"ais tree mismatch {path}")
            continue
        if not path.is_file() or path.stat().st_size != row["size"] or \
                sha256_bytes(path.read_bytes()) != row["sha256"]:
            stats["failures"].append(f"ais blob mismatch {path}")
        if row["size"] == 0:
            stats["failures"].append(f"empty ais blob {path}")
        ai_rows.setdefault(row["source"], []).append(row)
    for source, rows in ai_rows.items():
        path = Path(source)
        if not path.is_file():
            stats["failures"].append(f"missing ais source {path}")
            continue
        try:
            script = aismod.Ais(path.read_bytes(), source)
        except aismod.AisError as error:
            stats["failures"].append(f"ais source {source}: {error}")
            continue
        expected = {item["name"]: item["size"] for item in script.outputs()
                    if item["kind"] == "blob"}
        actual = {row["local"]: row["size"] for row in rows}
        if expected != actual:
            stats["failures"].append(f"ais outputs mismatch {source}")
        problems = script.problems()
        if problems:
            stats["failures"].append(f"ais structure {source}: {problems[0]}")
        stats["ai"] += 1
    for row in load_jsonl(out / "manifest_media.jsonl"):
        base_dir = out / row["path"]
        if row["type"] == "mad":
            manifest_path = base_dir / "manifest.json"
            if not manifest_path.is_file():
                stats["failures"].append(f"missing {manifest_path}")
                continue
            media = json.loads(manifest_path.read_text(encoding="utf-8"))
            for frame in media["frames"]:
                path = base_dir / frame["file"]
                if not path.is_file() or path.stat().st_size != frame["size"] or \
                        sha256_bytes(path.read_bytes()) != frame["sha256"]:
                    stats["failures"].append(f"mad frame mismatch {path}")
            for entry in media["audio"]:
                if entry["status"] != "ok":
                    stats["mad_undecoded"].append(f"{row['source']}: {entry['status']}")
                    if (base_dir / "audio" / "stream.wav").exists():
                        stats["failures"].append(
                            f"mad wrote audio for undecoded stream {row['source']}")
                    continue
                item = entry["files"][0]
                path = base_dir / item["file"]
                if not path.is_file() or path.stat().st_size != item["size"] or \
                        sha256_bytes(path.read_bytes()) != item["sha256"]:
                    stats["failures"].append(f"mad audio mismatch {path}")
                    continue
                fields = adpcmmod.wav_fields(path.read_bytes())
                if fields["bytes"] != entry["samples"] * entry["channels"] * 2 or \
                        fields["rate"] != entry["sample_rate"] or \
                        fields["channels"] != entry["channels"] or fields["bits"] != 16:
                    stats["failures"].append(f"mad wav header mismatch {path}: {fields}")
                stats["mad_audio"] += 1
        elif row["type"] == "xwb":
            waves = list(base_dir.glob("*.wav"))
            if len(waves) != row["waves"]:
                stats["failures"].append(f"xwb count mismatch {base_dir}")
            for path in waves:
                with path.open("rb") as handle:
                    if handle.read(12)[:4] not in (b"RIFF", b"RIFX"):
                        stats["failures"].append(f"xwb non-RIFF {path}")
        elif row["type"] == "xmv":
            manifest_path = base_dir / "manifest.json"
            if not manifest_path.is_file():
                stats["failures"].append(f"missing {manifest_path}")
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            waves = [item for item in manifest["audio"] if item.get("kind") == "wav"]
            video = manifest["video"]
            if video:
                path = base_dir / video["file"]
                if not path.is_file() or path.stat().st_size != video["size"]:
                    stats["failures"].append(f"xmv avi size mismatch {path}")
                else:
                    try:
                        streams, chunks, entries = xmvmod.avi_stats(path.read_bytes())
                    except ValueError as error:
                        stats["failures"].append(f"xmv avi {path}: {error}")
                    else:
                        if chunks != video["chunks"] or entries != video["chunks"]:
                            stats["failures"].append(
                                f"xmv avi index {path}: {chunks} chunks / {entries} "
                                f"index entries != {video['chunks']}")
                        if streams != 1 + len(waves):
                            stats["failures"].append(
                                f"xmv avi streams {path}: {streams} != {1 + len(waves)}")
                        if chunks != video["frames"] + video["audio_chunks"]:
                            stats["failures"].append(
                                f"xmv avi chunk count {path}: {chunks} != "
                                f"{video['frames']} frames + {video['audio_chunks']} audio")
            for audio in waves:
                path = base_dir / audio["file"]
                if not path.is_file() or path.stat().st_size != audio["size"]:
                    stats["failures"].append(f"xmv wav mismatch {path}")
                    continue
                fields = adpcmmod.wav_fields(path.read_bytes())
                if fields is None:
                    stats["failures"].append(f"xmv wav not PCM16 {path}")
                elif (fields["rate"], fields["channels"], fields["bytes"]) != \
                        (audio["rate"], audio["channels"], audio["bytes"]):
                    stats["failures"].append(
                        f"xmv wav header {path}: {fields['rate']}/{fields['channels']}/"
                        f"{fields['bytes']} != {audio['rate']}/{audio['channels']}/"
                        f"{audio['bytes']}")
        elif row["type"] == "xpr":
            if not base_dir.is_dir() or len(list(base_dir.iterdir())) != row["files"]:
                stats["failures"].append(f"xpr file count mismatch {base_dir}")
        stats["media"] += 1
    med_report = out / "reports" / "med.json"
    if med_report.is_file():
        med_data = json.loads(med_report.read_text(encoding="utf-8"))
        for item in med_data.get("items", []):
            if not (out / item["path"] / "manifest.json").is_file():
                stats["failures"].append(f"missing med manifest {item['path']}")
            stats["med"] += 1
    dump_report = out / "reports" / "dumps.json"
    if dump_report.is_file():
        expected = json.loads(dump_report.read_text(encoding="utf-8"))
        actual_dumps = sum(1 for _ in (out / "dumps").rglob("*.txt"))
        actual_maps = sum(1 for _ in (out / "maps" / "pak").rglob("*.map"))
        if actual_dumps != expected.get("dumps", actual_dumps):
            stats["failures"].append(f"dump count {actual_dumps} != {expected.get('dumps')}")
        if actual_maps != expected.get("pak_maps", actual_maps):
            stats["failures"].append(f"pak map count {actual_maps} != {expected.get('pak_maps')}")
        stats["dumps"] = actual_dumps
    write_json(out / "reports" / "verify.json", stats)
    print(f"verify: {stats['cats']} cat payloads, {stats['textures']} PNG, "
          f"{stats['audio']} audio, {stats['mus']} mus files, {stats['ai']} ais files, "
          f"{stats['media']} media ({stats['mad_audio']} MAD audio WAV, "
          f"{len(stats['mad_undecoded'])} not decoded), "
          f"{stats['med']} med, {stats['dumps']} dumps, "
          f"{len(stats['failures'])} failures")
    return stats


def main(argv=None):
    parser = argparse.ArgumentParser(description="Bulk-unpack all BF2MC formats")
    parser.add_argument("stage", nargs="?", default="plan",
                        choices=["plan", "inventory", "cats", "textures", "audio",
                                 "ai", "media", "med", "dumps", "verify", "all"])
    parser.add_argument("inputs", nargs="*", default=list(DEFAULT_INPUTS))
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args(argv)
    global LIMIT
    LIMIT = args.limit
    inputs = [Path(item) for item in (args.inputs or DEFAULT_INPUTS)]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if args.stage in ("plan", "inventory", "all"):
        stage_inventory(inputs, out)
    if args.stage in ("cats", "all"):
        stage_cats(inputs, out)
    if args.stage in ("textures", "all"):
        stage_textures(inputs, out)
    if args.stage in ("audio", "all"):
        stage_audio(inputs, out)
    if args.stage in ("ai", "all"):
        stage_ai(inputs, out)
    if args.stage in ("media", "all"):
        stage_media(inputs, out)
    if args.stage in ("med", "all"):
        stage_med(inputs, out)
    if args.stage in ("dumps", "all"):
        stage_dumps(inputs, out)
    if args.stage in ("verify", "all"):
        return 0 if not stage_verify(out)["failures"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
