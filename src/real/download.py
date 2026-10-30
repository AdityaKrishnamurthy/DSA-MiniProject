"""Download the original timestamped CIC-IDS2017 flow CSVs."""
import argparse
from hashlib import file_digest
from pathlib import Path
from shutil import copyfileobj
from urllib.request import urlopen
from zipfile import ZipFile

from src.config import BASE_DIR

DATA_DIR = Path(BASE_DIR) / "data" / "real"
ARCHIVE_NAME = "GeneratedLabelledFlows.zip"
ARCHIVE_URL = "https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/csvs/" + ARCHIVE_NAME
ARCHIVE_SHA256 = "7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a"
CAPTURES = {
    "wednesday": "Wednesday-workingHours.pcap_ISCX.csv",
    "friday_ddos": "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "friday_portscan": "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
}


def verify_archive(path: Path) -> None:
    with path.open("rb") as handle:
        digest = file_digest(handle, "sha256").hexdigest()
    if digest != ARCHIVE_SHA256:
        raise ValueError(f"Archive checksum mismatch for {path.name}: {digest}")


def download(data_dir: Path = DATA_DIR, archive: Path | None = None) -> dict[str, Path]:
    data_dir.mkdir(parents=True, exist_ok=True)
    if archive is None:
        archive = data_dir / ARCHIVE_NAME
        if not archive.exists():
            partial = archive.with_suffix(".download")
            try:
                print(f"Downloading {ARCHIVE_NAME}...", flush=True)
                with urlopen(ARCHIVE_URL, timeout=45) as response, partial.open("wb") as output:
                    copyfileobj(response, output, length=1024 * 1024)
                verify_archive(partial)
                partial.replace(archive)
            finally:
                partial.unlink(missing_ok=True)
    verify_archive(archive)
    paths = {}
    with ZipFile(archive) as dataset:
        members = {Path(member.filename).name.casefold(): member for member in dataset.infolist()}
        for split, name in CAPTURES.items():
            member = members[name.casefold()]
            destination = data_dir / name
            partial = destination.with_suffix(".tmp")
            try:
                with dataset.open(member) as source, partial.open("wb") as output:
                    copyfileobj(source, output, length=1024 * 1024)
                partial.replace(destination)
            finally:
                partial.unlink(missing_ok=True)
            paths[split] = destination
            print(f"{split}: {destination.stat().st_size} bytes")
    return paths


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="Path to the original ZIP if already downloaded.")
    args = parser.parse_args()
    download(archive=args.archive)
