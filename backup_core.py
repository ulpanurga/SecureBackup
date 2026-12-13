"""
backup_core.py — логика резервного копирования, восстановления и проверки.

Каждая резервная копия — это два зашифрованных файла в папке для копий:
    backup_<id>.data.enc — zip-архив с содержимым файлов;
    backup_<id>.meta.enc — манифест (JSON): список ВСЕХ файлов исходной папки
                           на момент копии, их SHA-256, размер и в какой копии
                           лежит содержимое (stored_in).

Полная копия хранит все файлы. Инкрементная хранит только новые и изменённые
файлы (у которых изменился хэш), а для остальных ссылается на предыдущие копии.
Поэтому восстановление из любой копии даёт полное состояние папки на её момент.
"""

import io
import json
import os
import re
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath

from crypto_utils import (DecryptionError, decrypt, encrypt, sha256_bytes,
                          sha256_file)

DATA_SUFFIX = ".data.enc"
META_SUFFIX = ".meta.enc"
PREFIX = "backup_"
LOG_NAME = "backup.log"


class BackupError(Exception):
    """Ошибка операции резервного копирования (понятное сообщение для пользователя)."""


class BackupManager:
    def __init__(self, backup_dir, log_callback=None):
        self.backup_dir = Path(backup_dir).resolve()
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self._log_callback = log_callback

    # ------------------------------------------------------------ журнал
    LEVELS = ("INFO", "OK", "WARN", "ERROR")

    def log(self, message: str, level: str = "INFO"):
        """Запись в журнал. level: INFO — событие, OK — успех,
        WARN — предупреждение, ERROR — ошибка."""
        ts = f"{datetime.now():%Y-%m-%d %H:%M:%S}"
        with open(self.backup_dir / LOG_NAME, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] [{level}] {message}\n")
        if self._log_callback:
            self._log_callback(ts, level, message)

    def read_log(self) -> list:
        """Читает файл журнала: список (время, уровень, сообщение)."""
        path = self.backup_dir / LOG_NAME
        if not path.exists():
            return []
        entries = []
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"\[(.+?)\] (?:\[(INFO|OK|WARN|ERROR)\] )?(.*)", line)
            if m:
                entries.append((m.group(1), m.group(2) or "INFO", m.group(3)))
        return entries

    # ------------------------------------------------------------ статистика
    def disk_usage(self) -> int:
        """Сколько байт занимают зашифрованные копии на диске (пароль не нужен)."""
        return sum(p.stat().st_size for p in self.backup_dir.glob(f"{PREFIX}*.enc"))

    @staticmethod
    def compute_stats(metas: list) -> dict:
        """Статистика по списку манифестов для главной панели."""
        full = [m for m in metas if m["type"] == "full"]
        last = metas[-1] if metas else None
        # сколько данных пришлось бы хранить, если бы все копии были полными
        if_all_full = sum(sum(f["size"] for f in m["files"].values()) for m in metas)
        actually_stored = sum(
            sum(f["size"] for f in m["files"].values() if f["stored_in"] == m["id"])
            for m in metas)
        return {
            "total": len(metas),
            "full": len(full),
            "incremental": len(metas) - len(full),
            "last_created": last["created"].replace("T", " ") if last else "—",
            "last_files": len(last["files"]) if last else 0,
            "last_size": sum(f["size"] for f in last["files"].values()) if last else 0,
            "saved_bytes": max(if_all_full - actually_stored, 0),
        }

    # ------------------------------------------------------------ пути
    def _data_path(self, backup_id):
        return self.backup_dir / f"{PREFIX}{backup_id}{DATA_SUFFIX}"

    def _meta_path(self, backup_id):
        return self.backup_dir / f"{PREFIX}{backup_id}{META_SUFFIX}"

    @staticmethod
    def _write_atomic(path: Path, data: bytes):
        """Сначала пишет во временный файл, потом переименовывает,
        чтобы при сбое не осталось полузаписанной копии."""
        tmp = path.with_suffix(path.suffix + ".tmp")
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    # ------------------------------------------------------------ список копий
    def list_backups(self) -> list:
        """Идентификаторы копий от старой к новой (id начинается с даты и времени)."""
        ids = []
        for p in self.backup_dir.glob(f"{PREFIX}*{META_SUFFIX}"):
            ids.append(p.name[len(PREFIX):-len(META_SUFFIX)])
        return sorted(ids)

    def load_meta(self, backup_id: str, password: str) -> dict:
        path = self._meta_path(backup_id)
        if not path.exists():
            raise BackupError(f"Не найден манифест копии {backup_id}")
        try:
            data = decrypt(path.read_bytes(), password)
        except DecryptionError:
            # событие безопасности: неудачная попытка доступа к копии
            self.log(f"Отказ в доступе к копии {backup_id}: неверный пароль "
                     f"или манифест изменён", "WARN")
            raise
        return json.loads(data.decode("utf-8"))

    # ------------------------------------------------------------ сканирование
    def scan_source(self, source: Path) -> dict:
        """Возвращает {относительный_путь: {sha256, size}} для всех файлов папки."""
        result = {}
        for root, dirs, files in os.walk(source):
            root_path = Path(root).resolve()
            # не копируем саму папку с копиями, если она внутри исходной
            if root_path == self.backup_dir or self.backup_dir in root_path.parents:
                dirs[:] = []
                continue
            for name in files:
                full = root_path / name
                rel = full.relative_to(source).as_posix()
                try:
                    result[rel] = {"sha256": sha256_file(full),
                                   "size": full.stat().st_size}
                except OSError as e:
                    self.log(f"Не удалось прочитать {rel}: {e}", "WARN")
        return result

    # ------------------------------------------------------------ создание копии
    def create_backup(self, source_dir, password: str, incremental: bool = False) -> dict:
        source = Path(source_dir).resolve()
        if not source.is_dir():
            raise BackupError("Исходная папка не существует")
        if source == self.backup_dir:
            raise BackupError("Папка для копий не может совпадать с исходной")
        if not password:
            raise BackupError("Введите пароль")

        kind = "инкрементной" if incremental else "полной"
        self.log(f"Начато создание {kind} копии папки {source}")

        prev_meta = None
        if incremental:
            existing = self.list_backups()
            if not existing:
                raise BackupError("Нет ни одной копии. Сначала создайте полную копию.")
            prev_meta = self.load_meta(existing[-1], password)  # проверяет и пароль
            if prev_meta["source"] != str(source):
                raise BackupError(
                    "Последняя копия сделана для другой папки:\n" + prev_meta["source"])

        backup_id = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        current = self.scan_source(source)
        prev_files = prev_meta["files"] if prev_meta else {}

        files_meta, to_store = {}, []
        for rel, info in current.items():
            old = prev_files.get(rel)
            if incremental and old and old["sha256"] == info["sha256"]:
                files_meta[rel] = dict(info, stored_in=old["stored_in"])  # не изменился
            else:
                files_meta[rel] = dict(info, stored_in=backup_id)
                to_store.append(rel)
        deleted = sorted(set(prev_files) - set(current))

        # архивируем новые и изменённые файлы в память
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for rel in to_store:
                data = (source / rel).read_bytes()
                # хэш берём по фактически прочитанным байтам
                files_meta[rel]["sha256"] = sha256_bytes(data)
                files_meta[rel]["size"] = len(data)
                zf.writestr(rel, data)

        meta = {
            "format": 1,
            "id": backup_id,
            "type": "incremental" if incremental else "full",
            "created": datetime.now().isoformat(timespec="seconds"),
            "source": str(source),
            "parent": prev_meta["id"] if prev_meta else None,
            "stored_count": len(to_store),
            "deleted": deleted,
            "files": files_meta,
        }

        self._write_atomic(self._data_path(backup_id), encrypt(buffer.getvalue(), password))
        self._write_atomic(self._meta_path(backup_id),
                           encrypt(json.dumps(meta, ensure_ascii=False).encode("utf-8"), password))

        self.log(f"Копия {backup_id} создана: файлов всего {len(current)}, "
                 f"сохранено новых/изменённых {len(to_store)}, удалено с прошлой копии {len(deleted)}", "OK")
        return meta

    # ------------------------------------------------------------ чтение архивов
    def _open_archive(self, backup_id, password) -> zipfile.ZipFile:
        path = self._data_path(backup_id)
        if not path.exists():
            raise BackupError(f"Отсутствует файл данных копии {backup_id} "
                              f"(нужен для восстановления цепочки копий)")
        return zipfile.ZipFile(io.BytesIO(decrypt(path.read_bytes(), password)))

    def _group_by_archive(self, files: dict) -> dict:
        groups = {}
        for rel, info in files.items():
            groups.setdefault(info["stored_in"], []).append(rel)
        return groups

    # ------------------------------------------------------------ восстановление
    def restore(self, backup_id, password, target_dir, selected=None) -> dict:
        """Восстанавливает все файлы копии (или только selected) в target_dir.
        Каждый файл перед записью сверяется с SHA-256 из манифеста."""
        target = Path(target_dir).resolve()
        target.mkdir(parents=True, exist_ok=True)
        meta = self.load_meta(backup_id, password)
        files = meta["files"]
        if selected is not None:
            files = {k: v for k, v in files.items() if k in set(selected)}

        self.log(f"Начато восстановление копии {backup_id} ({len(files)} файлов) в {target}")
        restored, errors = 0, []
        for archive_id, paths in self._group_by_archive(files).items():
            try:
                zf = self._open_archive(archive_id, password)
            except (BackupError, DecryptionError) as e:
                errors.extend(f"{p}: {e}" for p in paths)
                continue
            with zf:
                for rel in paths:
                    # защита от выхода за пределы папки ("../")
                    pure = PurePosixPath(rel)
                    if pure.is_absolute() or ".." in pure.parts:
                        errors.append(f"{rel}: недопустимый путь")
                        continue
                    try:
                        data = zf.read(rel)
                    except KeyError:
                        errors.append(f"{rel}: отсутствует в архиве {archive_id}")
                        continue
                    if sha256_bytes(data) != files[rel]["sha256"]:
                        errors.append(f"{rel}: хэш не совпадает, файл не восстановлен")
                        continue
                    out = target / pure
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(data)
                    restored += 1

        self.log(f"Восстановление завершено: успешно {restored}, ошибок {len(errors)}",
                 "ERROR" if errors else "OK")
        for e in errors:
            self.log(e, "ERROR")
        return {"restored": restored, "errors": errors}

    # ------------------------------------------------------------ проверка целостности
    def verify(self, backup_id, password) -> dict:
        """Проверяет копию без восстановления: расшифровывает все нужные архивы
        (тег GCM) и сверяет SHA-256 каждого файла с манифестом.
        Возвращает подробный отчёт по каждому файлу."""
        meta = self.load_meta(backup_id, password)
        self.log(f"Проверка целостности копии {backup_id}")
        details, errors = [], []
        for archive_id, paths in self._group_by_archive(meta["files"]).items():
            try:
                zf = self._open_archive(archive_id, password)
            except (BackupError, DecryptionError) as e:
                errors.append(f"Архив {archive_id}: {e}")
                for rel in paths:
                    details.append(self._detail(meta, rel, "archive_error"))
                continue
            with zf:
                for rel in paths:
                    try:
                        data = zf.read(rel)
                    except KeyError:
                        errors.append(f"{rel}: отсутствует в архиве {archive_id}")
                        details.append(self._detail(meta, rel, "missing"))
                        continue
                    if sha256_bytes(data) != meta["files"][rel]["sha256"]:
                        errors.append(f"{rel}: хэш не совпадает")
                        details.append(self._detail(meta, rel, "changed"))
                    else:
                        details.append(self._detail(meta, rel, "ok"))
        details.sort(key=lambda d: d["path"])
        checked = sum(1 for d in details if d["status"] == "ok")
        if errors:
            self.log(f"ОБНАРУЖЕНЫ НАРУШЕНИЯ: файлов в порядке {checked}, "
                     f"повреждено или изменено {len(details) - checked}", "ERROR")
            for e in errors:
                self.log(e, "ERROR")
        else:
            self.log(f"Целостность подтверждена: проверено файлов {checked}", "OK")
        return {
            "backup_id": backup_id,
            "backup_created": meta["created"].replace("T", " "),
            "backup_type": meta["type"],
            "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "checked": checked,
            "errors": errors,
            "details": details,
        }

    @staticmethod
    def _detail(meta, rel, status):
        info = meta["files"][rel]
        return {"path": rel, "size": info["size"], "sha256": info["sha256"],
                "stored_in": info["stored_in"], "status": status}

    # ------------------------------------------------------------ удаление старых копий
    def cleanup(self, password, keep_full_chains: int = 3) -> list:
        """Оставляет последние N цепочек (полная копия + её инкрементные),
        более старые удаляет. Возвращает список удалённых id."""
        ids = self.list_backups()
        metas = [self.load_meta(i, password) for i in ids]
        full_ids = [m["id"] for m in metas if m["type"] == "full"]
        if len(full_ids) <= keep_full_chains:
            return []
        boundary = full_ids[-keep_full_chains]          # самая старая сохраняемая полная
        to_delete = [i for i in ids if i < boundary]
        for i in to_delete:
            for p in (self._data_path(i), self._meta_path(i)):
                if p.exists():
                    p.unlink()
        self.log(f"Удалены старые копии: {', '.join(to_delete)}", "OK")
        return to_delete
