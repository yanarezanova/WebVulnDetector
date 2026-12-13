"""Validate uploaded Python projects and prepare a bounded Bandit input."""

from contextlib import contextmanager
from pathlib import Path, PurePosixPath
import shutil
import stat
from tempfile import TemporaryDirectory
import unicodedata
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo
import zlib

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_ARCHIVE_BYTES = 48 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 1024
MAX_ARCHIVE_DEPTH = 24
COPY_CHUNK = 64 * 1024


class InvalidProject(ValueError):
    """The input cannot be treated as a supported Python project."""


class ProjectTooLarge(InvalidProject):
    """The input exceeds a storage or extraction budget."""


def _archive_sources(archive: ZipFile) -> list[tuple[ZipInfo, PurePosixPath]]:
    members = archive.infolist()
    if len(members) > MAX_ARCHIVE_ENTRIES:
        raise ProjectTooLarge("В ZIP допускается не более 1024 записей.")
    if sum(member.file_size for member in members) > MAX_ARCHIVE_BYTES:
        raise ProjectTooLarge("Размер содержимого ZIP не должен превышать 48 МиБ.")

    sources = []
    seen = {}
    for member in members:
        name = member.orig_filename
        path = PurePosixPath(name)
        if (not path.parts or path.is_absolute() or ".." in path.parts
                or any(char in name for char in ("\x00", "\\", ":"))):
            raise InvalidProject("ZIP содержит недопустимый путь.")
        if (len(path.parts) > MAX_ARCHIVE_DEPTH or len(path.as_posix()) > 380
                or any(len(part.encode("utf-8")) > 255 for part in path.parts)):
            raise InvalidProject("Путь в ZIP слишком длинный.")
        if member.flag_bits & 1 or member.compress_type not in (ZIP_STORED, ZIP_DEFLATED):
            raise InvalidProject("Используйте обычный ZIP без пароля, с методом Store или Deflate.")
        mode = stat.S_IFMT(member.external_attr >> 16)
        is_dir = member.is_dir()
        if mode not in (0, stat.S_IFDIR if is_dir else stat.S_IFREG):
            raise InvalidProject("ZIP должен содержать обычные файлы и каталоги.")
        key = tuple(unicodedata.normalize("NFC", part).casefold() for part in path.parts)
        if key in seen:
            raise InvalidProject("ZIP содержит повторяющиеся пути.")
        seen[key] = is_dir
        if not is_dir and path.suffix == ".py":
            sources.append((member, path))

    if any(key[:n] in seen and not seen[key[:n]] for key in seen for n in range(1, len(key))):
        raise InvalidProject("Пути файлов и каталогов в ZIP конфликтуют.")
    if not sources:
        raise InvalidProject("В ZIP нужен хотя бы один файл .py.")
    return sources


def save_project(upload, filename: str | None, size: int | None, scan_id: str) -> Path:
    name = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    if ("\x00" in name or ":" in name or len(name.encode("utf-8")) > 255
            or Path(name).suffix.lower() not in {".zip", ".py"}):
        raise InvalidProject("Загрузите файл .py или ZIP-архив.")
    if size is not None and size > MAX_UPLOAD_BYTES:
        raise ProjectTooLarge("Размер файла не должен превышать 10 МиБ.")

    directory = Path("uploads") / scan_id
    directory.mkdir(mode=0o700)
    path = directory / name
    try:
        total = 0
        with path.open("xb") as dest:
            while (chunk := upload.read(COPY_CHUNK)):
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise ProjectTooLarge("Размер файла не должен превышать 10 МиБ.")
                dest.write(chunk)
        if total == 0:
            raise InvalidProject("Загружен пустой файл.")
        if path.suffix.lower() == ".zip":
            with ZipFile(path) as archive:
                _archive_sources(archive)
        return path
    except (BadZipFile, UnicodeError) as exc:
        shutil.rmtree(directory)
        raise InvalidProject("Не удалось прочитать ZIP-архив.") from exc
    except Exception:
        shutil.rmtree(directory)
        raise


@contextmanager
def bandit_target(path: Path):
    if path.suffix.lower() != ".zip":
        yield path
        return
    with TemporaryDirectory(prefix="source-", dir=path.parent) as directory:
        root = Path(directory)
        with ZipFile(path) as archive:
            sources = _archive_sources(archive)
            remaining = MAX_ARCHIVE_BYTES
            for member, relative in sources:
                out = root.joinpath(*relative.parts)
                out.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                try:
                    with archive.open(member) as source, out.open("xb") as dest:
                        while (chunk := source.read(COPY_CHUNK)):
                            written += len(chunk)
                            remaining -= len(chunk)
                            if written > member.file_size or remaining < 0:
                                raise ProjectTooLarge("Содержимое ZIP превышает допустимый размер.")
                            dest.write(chunk)
                except (BadZipFile, EOFError, zlib.error) as exc:
                    raise InvalidProject("Файл Python внутри ZIP повреждён.") from exc
                if written != member.file_size:
                    raise InvalidProject("Файл Python внутри ZIP повреждён.")
        yield root
