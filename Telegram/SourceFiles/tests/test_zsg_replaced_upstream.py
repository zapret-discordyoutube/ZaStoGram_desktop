"""Files of Telegram that ZaStoGram replaces stay as they are and are not compiled; a merge that changes one is noticed here."""
from hashlib import sha1
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LIST = ROOT / "Telegram/zsg_replaced_upstream.txt"


def test_replaced_files_of_telegram():
    cmake = "".join((ROOT / "Telegram" / name).read_text(encoding="utf-8") for name in ("CMakeLists.txt", "cmake/td_mtproto.cmake"))
    changed = []
    for line in LIST.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line:
            continue
        blob, path, replacement = line.split(" ", 2)
        data = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        if sha1(b"blob %d\0" % len(data) + data).hexdigest() != blob:
            changed.append(f"Telegram has changed {path}: carry it over to {replacement}, then write its new git blob into {LIST.name}")
        name = path.split("SourceFiles/")[1]
        assert f" {name}\n" not in cmake, f"{path} must not be compiled: {replacement} is used"
    assert not changed, "\n".join(changed)


if __name__ == "__main__":
    test_replaced_files_of_telegram()
