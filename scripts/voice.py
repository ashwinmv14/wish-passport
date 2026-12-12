"""Narration MP3s from docs/voice/script.md with ElevenLabs (one voice, default settings).

Run under the media-tools Environment so the key never touches disk or the repo:
    op run --account my.1password.com --environment <media-tools-id> -- .venv/bin/python scripts/voice.py [S3 ...]
Needs ELEVENLABS_API_KEY (and optional ELEVENLABS_VOICE_ID) in that Environment.
No args: all sections. Args: only those sections ("regen S3"). Then rewrites durations.json and
full_narration.mp3 (sections joined in playback order) and prints characters used.
"""
import json
import os
import pathlib
import re
import subprocess
import sys

import requests

VOICE_DIR = pathlib.Path(__file__).resolve().parent.parent / "docs" / "voice"
ORDER = ["S1", "S2", "S3", "ARCH", "PROOFHOW", "S5", "S6"]
DEFAULT_VOICE = "21m00Tcm4TlvDq8ikWAM"  # ElevenLabs premade voice "Rachel"


def sections():
    text = (VOICE_DIR / "script.md").read_text()
    found = dict(re.findall(r"^## (\w+)\n\n(.+?)\n(?=\n## |\Z)", text, flags=re.S | re.M))
    return {k: " ".join(found[k].split()) for k in ORDER if k in found}


def seconds(path):
    out = subprocess.run(["afinfo", str(path)], capture_output=True, text=True).stdout
    return round(float(re.search(r"estimated duration: ([\d.]+)", out)[1]), 2)


def frames(data):
    """MPEG audio frames only: drop the ID3v2 tag and the Xing/Info header frame, whose length field
    would make players stop after the first section of the joined file."""
    if data[:3] == b"ID3":
        data = data[10 + ((data[6] << 21) | (data[7] << 14) | (data[8] << 7) | data[9]):]
    head = data[:200]
    if b"Xing" in head or b"Info" in head:
        b2 = data[2]
        rate = [None, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320][b2 >> 4] * 1000
        sr = [44100, 48000, 32000][(b2 >> 2) & 3]
        data = data[144 * rate // sr + ((b2 >> 1) & 1):]
    if data[-128:-125] == b"TAG":
        data = data[:-128]
    return data


def join():
    durations = {n: seconds(VOICE_DIR / f"{n}.mp3") for n in ORDER if (VOICE_DIR / f"{n}.mp3").exists()}
    (VOICE_DIR / "durations.json").write_text(json.dumps(durations, indent=1) + "\n")
    with open(VOICE_DIR / "full_narration.mp3", "wb") as f:
        for n in durations:
            f.write(frames((VOICE_DIR / f"{n}.mp3").read_bytes()))
    return durations


def main(only):
    if only == {"JOIN"}:
        d = join(); print(f"joined; durations: {d}; total {round(sum(d.values()), 1)} s"); return
    key = os.environ.get("ELEVENLABS_API_KEY")
    if not key:
        sys.exit("ELEVENLABS_API_KEY missing: run under op run --environment <media-tools-id>")
    voice = os.environ.get("ELEVENLABS_VOICE_ID", DEFAULT_VOICE)
    secs, used = sections(), 0
    for name, text in secs.items():
        if only and name not in only:
            continue
        r = requests.post(f"https://api.elevenlabs.io/v1/text-to-speech/{voice}",
                          headers={"xi-api-key": key, "accept": "audio/mpeg"},
                          json={"text": text, "model_id": "eleven_multilingual_v2"}, timeout=120)
        r.raise_for_status()
        (VOICE_DIR / f"{name}.mp3").write_bytes(r.content)
        used += len(text)
        print(f"{name}.mp3  {len(text)} chars")
    durations = join()
    print(f"characters used this run: {used}; durations: {durations}; total {round(sum(durations.values()), 1)} s")


if __name__ == "__main__":
    main(set(a.upper() for a in sys.argv[1:] if a.lower() != "regen"))
