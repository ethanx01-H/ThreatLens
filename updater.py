"""Check GitHub Releases and download the matching Windows installer."""

import hashlib
import re
from pathlib import Path

import requests


LATEST_RELEASE_URL = "https://api.github.com/repos/ethanx01-H/ThreatLens/releases/latest"
USER_AGENT = "ThreatLens-Desktop-Updater"


def parse_version(value: str):
    """Parse a release tag or MSI version into a comparable integer tuple."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", value.strip())
    if not match:
        raise ValueError(f"Unsupported ThreatLens version: {value}")
    return tuple(int(part or 0) for part in match.groups())


def get_latest_release():
    response = requests.get(
        LATEST_RELEASE_URL,
        headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT},
        timeout=(5, 20),
    )
    response.raise_for_status()
    release = response.json()
    tag = release.get("tag_name", "")
    version = parse_version(tag)
    version_text = tag[1:] if tag.startswith("v") else tag
    expected_name = f"ThreatLens-{version_text}-x64.msi"
    asset = next((item for item in release.get("assets", []) if item.get("name") == expected_name), None)
    if asset is None:
        raise RuntimeError(f"The latest release ({tag}) does not contain its Windows installer.")
    return {"tag": tag, "version": version, "release": release, "asset": asset}


def download_release_installer(update, destination: Path) -> Path:
    """Download the release MSI and verify its size and SHA-256 when available."""
    asset = update["asset"]
    url = asset.get("browser_download_url", "")
    if not url.startswith("https://github.com/"):
        raise RuntimeError("The release installer has an unexpected download URL.")

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    installer_path = destination / asset["name"]
    partial_path = installer_path.with_suffix(installer_path.suffix + ".download")
    digest = hashlib.sha256()
    size = 0

    try:
        with requests.get(url, headers={"User-Agent": USER_AGENT}, stream=True,
                          timeout=(5, 60), allow_redirects=True) as response:
            response.raise_for_status()
            with partial_path.open("wb") as output:
                for chunk in response.iter_content(chunk_size=1024 * 128):
                    if chunk:
                        output.write(chunk)
                        digest.update(chunk)
                        size += len(chunk)

        expected_size = asset.get("size")
        if size < 1024 or (expected_size is not None and size != expected_size):
            raise RuntimeError("The downloaded installer is incomplete or has an invalid size.")

        expected_digest = asset.get("digest") or ""
        if expected_digest.startswith("sha256:") and digest.hexdigest().lower() != expected_digest[7:].lower():
            raise RuntimeError("The downloaded installer failed its SHA-256 check.")

        partial_path.replace(installer_path)
        return installer_path
    except Exception:
        partial_path.unlink(missing_ok=True)
        raise
