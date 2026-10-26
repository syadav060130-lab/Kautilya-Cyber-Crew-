# -*- coding: utf-8 -*-
"""CyberDrishti - Hash utilities and basic image/video/audio forensics, risk scoring."""
from .ai_engine import *  # noqa: F401,F403

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6 — HASH UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

def compute_hashes(filepath: str, cb=None) -> Dict:
    h256, hmd5, hsha1 = hashlib.sha256(), hashlib.md5(), hashlib.sha1()
    result = {"sha256":"","md5":"","sha1":"","size_bytes":0,"error":""}
    if not os.path.exists(filepath):
        result["error"] = "File not found"; return result
    try:
        size = os.path.getsize(filepath)
        result["size_bytes"] = size
        read = 0
        with open(filepath,"rb") as f:
            while chunk := f.read(65536):
                h256.update(chunk); hmd5.update(chunk); hsha1.update(chunk)
                read += len(chunk)
                if cb and size:
                    cb(int(read*45/size)+5, f"Hashing {read/(1024*1024):.1f}MB…")
        result["sha256"] = h256.hexdigest()
        result["md5"]    = hmd5.hexdigest()
        result["sha1"]   = hsha1.hexdigest()
    except Exception as e:
        result["error"] = str(e)
    return result

def fmt_size(b: int) -> str:
    if b < 1024: return f"{b} B"
    if b < 1<<20: return f"{b/1024:.1f} KB"
    if b < 1<<30: return f"{b/(1<<20):.1f} MB"
    return f"{b/(1<<30):.2f} GB"


def _media_finding(category, severity, confidence, title, evidence):
    return {
        "category": category, "severity": severity, "confidence": confidence,
        "finding": title, "evidence": evidence,
    }


def analyze_image_forensics(path: str) -> Dict:
    if not HAS_PIL:
        raise RuntimeError("Pillow is required for image analysis. Install it with: pip install Pillow")
    hashes = compute_hashes(path)
    if hashes.get("error"):
        raise RuntimeError(hashes["error"])
    findings = []
    metadata = {}
    stat = os.stat(path)
    metadata["File name"] = os.path.basename(path)
    metadata["File size"] = fmt_size(stat.st_size)
    metadata["Modified (filesystem)"] = datetime.datetime.fromtimestamp(
        stat.st_mtime).isoformat(sep=" ", timespec="seconds")

    with Image.open(path) as source:
        metadata["Format"] = str(source.format or "Unknown")
        metadata["Dimensions"] = f"{source.width} x {source.height} px"
        metadata["Color mode"] = source.mode
        exif = source.getexif()
        exif_dates = []
        for tag_id, value in exif.items():
            tag = TAGS.get(tag_id, str(tag_id))
            if tag == "GPSInfo":
                try:
                    gps = exif.get_ifd(tag_id)
                except (AttributeError, KeyError, TypeError):
                    gps = value
                for gps_id, gps_value in gps.items():
                    gps_name = GPSTAGS.get(gps_id, str(gps_id))
                    metadata[f"GPS {gps_name}"] = str(gps_value)
                continue
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace").strip("\x00")
            if isinstance(value, (str, int, float)):
                metadata[tag] = str(value)[:300]
                if tag in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
                    try:
                        exif_dates.append(datetime.datetime.strptime(
                            str(value), "%Y:%m:%d %H:%M:%S"))
                    except ValueError:
                        findings.append(_media_finding(
                            "Timestamp", "Review", "Low", "Unparseable EXIF timestamp",
                            f"{tag} contains {value!r}."))

        if exif_dates:
            distinct_dates = sorted(set(exif_dates))
            if len(distinct_dates) > 1 and (
                    distinct_dates[-1] - distinct_dates[0]).total_seconds() > 300:
                findings.append(_media_finding(
                    "Timestamp", "Review", "Low", "EXIF timestamps disagree",
                    "DateTime, DateTimeOriginal, and/or DateTimeDigitized differ by "
                    f"{(distinct_dates[-1] - distinct_dates[0]).total_seconds():.0f} seconds."))
            if min(abs((date - datetime.datetime.fromtimestamp(stat.st_mtime)).total_seconds())
                   for date in exif_dates) > 86400:
                findings.append(_media_finding(
                    "Timestamp", "Review", "Low", "EXIF and filesystem timestamps differ",
                    "Embedded capture time differs from the filesystem modification time by "
                    "more than 24 hours; copying, clock drift, or editing can also explain this."))

        if not exif:
            findings.append(_media_finding(
                "Metadata", "Informational", "High", "No EXIF metadata present",
                "The image contains no readable EXIF block. Metadata may have been stripped "
                "normally or during editing; this alone does not establish manipulation."))

        ela_summary = "Not applicable (ELA is only available for JPEG images)."
        hotspots = []
        if str(source.format).upper() in ("JPEG", "JPG"):
            ela_source = source.convert("RGB")
            ela_source.thumbnail((1024, 1024))
            encoded = io.BytesIO()
            ela_source.save(encoded, format="JPEG", quality=90)
            encoded.seek(0)
            with Image.open(encoded) as recompressed:
                diff = ImageChops.difference(ela_source, recompressed.convert("RGB"))
                mean_error = sum(ImageStat.Stat(diff).mean) / 3.0
                tile_scores = []
                tile_size = 32
                for top in range(0, diff.height, tile_size):
                    for left in range(0, diff.width, tile_size):
                        box = (left, top, min(left + tile_size, diff.width),
                               min(top + tile_size, diff.height))
                        score = sum(ImageStat.Stat(diff.crop(box)).mean) / 3.0
                        tile_scores.append((score, box))
            scores = [score for score, _ in tile_scores]
            median = statistics.median(scores) if scores else 0.0
            mad = statistics.median(abs(score - median) for score in scores) if scores else 0.0
            threshold = median + max(3.0 * mad, 4.0)
            hotspots = [
                {"x": box[0], "y": box[1], "width": box[2] - box[0],
                 "height": box[3] - box[1], "mean_error": round(score, 2)}
                for score, box in sorted(tile_scores, reverse=True)
                if score > threshold
            ][:10]
            ela_summary = (f"Mean pixel difference after JPEG quality-90 recompression: "
                           f"{mean_error:.2f}/255; {len(hotspots)} highest-contrast tiles listed.")
            if hotspots:
                findings.append(_media_finding(
                    "Compression / ELA", "Review", "Low", "Localized ELA variation",
                    ela_summary + " Coordinates use the analysis image (resized to at most "
                    "1024 px); varied texture, prior compression, and image content can produce "
                    "the same pattern."))
            else:
                findings.append(_media_finding(
                    "Compression / ELA", "Informational", "Low", "No standout ELA tiles",
                    ela_summary + " This does not rule out editing."))
        else:
            findings.append(_media_finding(
                "Compression / ELA", "Informational", "High", "JPEG ELA not run",
                ela_summary))

    if not findings:
        findings.append(_media_finding(
            "Integrity", "Informational", "Low", "No automated anomaly flagged",
            "Automated checks did not identify a specific anomaly; manual examination remains necessary."))
    return {
        "media_type": "image", "path": os.path.abspath(path), "sha256": hashes["sha256"],
        "metadata": metadata, "findings": findings, "ela_hotspots": hotspots,
        "ela_summary": ela_summary,
    }


def analyze_video_forensics(path: str) -> Dict:
    if not HAS_CV2:
        raise RuntimeError(
            "OpenCV is required for video frame analysis. Install it with: "
            "pip install opencv-python-headless")
    capture = cv2.VideoCapture(path)
    if not capture.isOpened():
        capture.release()
        raise RuntimeError("OpenCV could not open this video file.")
    reported_count = int(capture.get(cv2.CAP_PROP_FRAME_COUNT))
    fps = float(capture.get(cv2.CAP_PROP_FPS))
    width = int(capture.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(capture.get(cv2.CAP_PROP_FRAME_HEIGHT))
    frames_read = 0
    previous_time = None
    previous_fingerprint = None
    fingerprints = {}
    timestamp_gaps = []
    nonmonotonic = []
    duplicate_frames = []
    large_transitions = []
    transition_scores = []
    frame_period_ms = 1000.0 / fps if fps > 0 else 0.0
    try:
        while True:
            ok, frame = capture.read()
            if not ok:
                break
            frames_read += 1
            timestamp_ms = float(capture.get(cv2.CAP_PROP_POS_MSEC))
            if not math.isfinite(timestamp_ms) or timestamp_ms < 0:
                timestamp_ms = (frames_read - 1) * frame_period_ms
            if previous_time is not None and frame_period_ms > 0:
                delta = timestamp_ms - previous_time
                if delta <= 0:
                    nonmonotonic.append(frames_read)
                elif delta > frame_period_ms * 1.5:
                    timestamp_gaps.append({
                        "before_frame": frames_read,
                        "gap_ms": round(delta, 2),
                        "expected_ms": round(frame_period_ms, 2),
                    })
            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
            small = cv2.resize(gray, (16, 16), interpolation=cv2.INTER_AREA)
            fingerprint = small.tobytes()
            if fingerprint in fingerprints and len(duplicate_frames) < 100:
                duplicate_frames.append({
                    "frame": frames_read, "matches_frame": fingerprints[fingerprint],
                    "timestamp_ms": round(timestamp_ms, 2),
                })
            else:
                fingerprints[fingerprint] = frames_read
            if previous_fingerprint is not None:
                changed = sum(abs(a - b) for a, b in zip(fingerprint, previous_fingerprint)) / 256.0
                transition_scores.append((changed, frames_read))
            previous_fingerprint = fingerprint
            previous_time = timestamp_ms
    finally:
        capture.release()

    if len(transition_scores) >= 5:
        values = [score for score, _ in transition_scores]
        median = statistics.median(values)
        mad = statistics.median(abs(value - median) for value in values)
        cutoff = median + max(6.0 * mad, 18.0)
        large_transitions = [
            {"frame": frame, "change_score": round(score, 2)}
            for score, frame in transition_scores if score > cutoff
        ][:100]
    findings = []
    if reported_count > 0 and reported_count != frames_read:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Moderate", "Declared and decoded frame counts differ",
            f"Container reports {reported_count} frames; decoder returned {frames_read}. "
            "Truncation, codec behavior, or a malformed index may also explain the mismatch."))
    if timestamp_gaps:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Moderate", "Frame timestamp gaps detected",
            f"{len(timestamp_gaps)} gaps exceed 1.5 times the nominal frame interval; "
            f"examples: {timestamp_gaps[:5]}."))
    if nonmonotonic:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Moderate", "Non-increasing frame timestamps",
            f"{len(nonmonotonic)} frames have timestamps that do not increase; "
            f"first frame numbers: {nonmonotonic[:10]}."))
    if duplicate_frames:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Low", "Repeated low-resolution frame fingerprints",
            f"{len(duplicate_frames)} frames match a prior 16x16 grayscale fingerprint; "
            f"examples: {duplicate_frames[:10]}. Static scenes and normal encoding can "
            "produce duplicate frames."))
    if large_transitions:
        findings.append(_media_finding(
            "Frame sequence", "Review", "Low", "Unusually large adjacent-frame changes",
            f"{len(large_transitions)} frame transitions exceed a robust median/MAD threshold; "
            f"examples: {large_transitions[:10]}. Scene cuts and camera motion are common causes."))
    if not findings:
        findings.append(_media_finding(
            "Frame sequence", "Informational", "Low", "No sequence anomaly flagged",
            "No timestamp gaps, count mismatch, or repeated fingerprints were found by these checks."))
    return {
        "media_type": "video", "path": os.path.abspath(path),
        "metadata": {
            "Width": width, "Height": height, "Reported frames": reported_count,
            "Decoded frames": frames_read, "Frame rate (reported)": fps,
            "Duration (reported seconds)": (
                round(reported_count / fps, 3) if fps > 0 and reported_count > 0 else "Unknown"),
        },
        "findings": findings, "timestamp_gaps": timestamp_gaps,
        "nonmonotonic_frames": nonmonotonic, "duplicate_frames": duplicate_frames,
        "large_transitions": large_transitions,
        "limitations": [
            "Frame ordering and missing-frame conclusions are heuristic; no original trusted "
            "recording manifest or camera signature is available.",
            "Large visual transitions may be ordinary scene cuts or camera motion.",
        ],
    }


def analyze_audio_forensics(path: str) -> Dict:
    findings = []
    segment_seconds = 1
    rms_values = []
    silent_segments = []
    repeated_segments = []
    repeated_hashes = {}
    spikes = []
    total_frames = 0
    with wave.open(path, "rb") as audio:
        channels = audio.getnchannels()
        sample_width = audio.getsampwidth()
        sample_rate = audio.getframerate()
        compression = audio.getcomptype()
        if compression != "NONE" or sample_width not in (1, 2, 3, 4):
            raise RuntimeError("Only uncompressed 8/16/24/32-bit PCM WAV audio is supported.")
        if channels < 1 or sample_rate <= 0:
            raise RuntimeError("WAV channel count or sample rate is invalid.")
        frames_per_segment = max(sample_rate * segment_seconds, 1)
        previous_sample = None
        segment_number = 0
        while True:
            raw = audio.readframes(frames_per_segment)
            if not raw:
                break
            frames = len(raw) // (sample_width * channels)
            total_frames += frames
            scale = float(1 << (sample_width * 8 - 1))
            squared_sum = 0.0
            sample_count = 0
            max_jump = 0.0
            step = sample_width
            for offset in range(0, frames * channels * sample_width, step):
                sample_bytes = raw[offset:offset + sample_width]
                if sample_width == 1:
                    sample = sample_bytes[0] - 128
                else:
                    sample = int.from_bytes(sample_bytes, "little", signed=True)
                normalized = sample / scale
                squared_sum += normalized * normalized
                sample_count += 1
                if previous_sample is not None:
                    max_jump = max(max_jump, abs(normalized - previous_sample))
                previous_sample = normalized
            rms = math.sqrt(squared_sum / sample_count) if sample_count else 0.0
            rms_values.append(rms)
            if rms < 0.001:
                silent_segments.append(segment_number)
            if max_jump > 0.95:
                spikes.append({"segment": segment_number, "max_sample_jump": round(max_jump, 4)})
            digest = hashlib.sha256(raw).hexdigest()
            if digest in repeated_hashes and len(repeated_segments) < 100:
                repeated_segments.append({
                    "segment": segment_number, "matches_segment": repeated_hashes[digest],
                })
            else:
                repeated_hashes[digest] = segment_number
            segment_number += 1

    duration = total_frames / sample_rate
    if not total_frames:
        raise RuntimeError("The WAV file contains no audio frames.")
    if silent_segments:
        findings.append(_media_finding(
            "Audio integrity", "Review", "Low", "Near-silent audio segments",
            f"{len(silent_segments)} one-second segments have RMS below -60 dBFS; "
            f"segment indexes: {silent_segments[:20]}. Silence may be expected."))
    if spikes:
        findings.append(_media_finding(
            "Audio integrity", "Review", "Low", "Abrupt sample discontinuities",
            f"{len(spikes)} segments contain a normalized adjacent-sample jump above 0.95; "
            f"examples: {spikes[:10]}. Transients and clipping can produce similar signals."))
    if repeated_segments:
        findings.append(_media_finding(
            "Audio integrity", "Review", "Low", "Repeated one-second audio segments",
            f"{len(repeated_segments)} segments are byte-identical to earlier segments; "
            f"examples: {repeated_segments[:10]}. Repeated speech, room tone, or silence may "
            "be natural."))
    if len(rms_values) >= 4:
        center = statistics.median(rms_values)
        spread = statistics.median(abs(value - center) for value in rms_values)
        flat_segments = [
            index for index, value in enumerate(rms_values)
            if abs(value - center) <= max(spread * 0.05, 0.00001)
        ]
        if len(flat_segments) / len(rms_values) > 0.8:
            findings.append(_media_finding(
                "Audio characteristics", "Review", "Low", "Unusually uniform segment loudness",
                f"{len(flat_segments)} of {len(rms_values)} one-second segments have near-identical "
                "RMS levels. Compression, steady background audio, and recording setup can "
                "produce this pattern."))
    if not findings:
        findings.append(_media_finding(
            "Audio integrity", "Informational", "Low", "No signal anomaly flagged",
            "The tested PCM signal checks did not flag a segment; this does not prove authenticity."))
    findings.append(_media_finding(
        "Voice authenticity", "Not determined", "None",
        "AI-generated voice attribution is not available",
        "Local signal heuristics cannot reliably determine whether a voice is synthetic or cloned. "
        "Use a validated, independently evaluated voice-forensics system and human review."))
    return {
        "media_type": "audio", "path": os.path.abspath(path),
        "metadata": {
            "Encoding": "Uncompressed PCM WAV", "Channels": channels,
            "Sample rate (Hz)": sample_rate, "Sample width (bits)": sample_width * 8,
            "Frames": total_frames, "Duration (seconds)": round(duration, 3),
            "Analysis window (seconds)": segment_seconds,
        },
        "findings": findings, "silent_segments": silent_segments,
        "repeated_segments": repeated_segments, "sample_discontinuities": spikes,
        "segment_rms": [round(value, 6) for value in rms_values],
        "limitations": [
            "Only uncompressed PCM WAV is supported; compressed formats must be converted "
            "with a documented, evidence-preserving workflow before analysis.",
            "Signal anomalies are triage indicators, not proof of editing or synthetic speech.",
            "AI-generated or cloned voice attribution is not performed by this analyzer.",
        ],
    }

__all__ = [_n for _n in dir() if not (_n.startswith('__') and _n.endswith('__'))]
