"""
tests.py — автоматические тесты (результаты можно вставить в главу «Тестирование»).
Запуск:  python tests.py
"""

import shutil
import tempfile
import unittest
from pathlib import Path

import crypto_utils
from backup_core import BackupError, BackupManager
from crypto_utils import DecryptionError

crypto_utils.KDF_ITERATIONS = 1_000   # ускоряем тесты (в программе — 600 000)
PASSWORD = "Str0ngPassw0rd"


def tree(folder: Path) -> dict:
    """{относительный путь: содержимое} для сравнения папок."""
    return {p.relative_to(folder).as_posix(): p.read_bytes()
            for p in folder.rglob("*") if p.is_file()}


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.src = self.tmp / "source"
        self.dst = self.tmp / "backups"
        self.out = self.tmp / "restored"
        (self.src / "docs").mkdir(parents=True)
        (self.src / "report.txt").write_text("Конфиденциальный отчёт", encoding="utf-8")
        (self.src / "docs" / "contract.txt").write_text("Договор №1", encoding="utf-8")
        (self.src / "docs" / "photo.bin").write_bytes(bytes(range(256)) * 100)
        self.mgr = BackupManager(self.dst)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_01_full_backup_and_restore(self):
        """Полная копия → восстановление: файлы идентичны исходным."""
        meta = self.mgr.create_backup(self.src, PASSWORD)
        report = self.mgr.restore(meta["id"], PASSWORD, self.out)
        self.assertEqual(report["errors"], [])
        self.assertEqual(tree(self.src), tree(self.out))

    def test_02_backup_is_encrypted(self):
        """Содержимое файлов не видно в зашифрованной копии."""
        self.mgr.create_backup(self.src, PASSWORD)
        for f in self.dst.glob("*.enc"):
            self.assertNotIn("Договор".encode("utf-8"), f.read_bytes())

    def test_03_wrong_password(self):
        """Неверный пароль — расшифровка отклоняется."""
        meta = self.mgr.create_backup(self.src, PASSWORD)
        with self.assertRaises(DecryptionError):
            self.mgr.restore(meta["id"], "wrong-password", self.out)

    def test_04_tampering_detected(self):
        """Изменение одного байта в копии обнаруживается при проверке."""
        meta = self.mgr.create_backup(self.src, PASSWORD)
        data_file = next(self.dst.glob("*.data.enc"))
        blob = bytearray(data_file.read_bytes())
        blob[len(blob) // 2] ^= 0x01
        data_file.write_bytes(bytes(blob))
        report = self.mgr.verify(meta["id"], PASSWORD)
        self.assertTrue(report["errors"])

    def test_05_incremental_stores_only_changes(self):
        """Инкрементная копия сохраняет только изменённые/новые файлы,
        а восстановление даёт полное актуальное состояние папки."""
        self.mgr.create_backup(self.src, PASSWORD)
        (self.src / "report.txt").write_text("Отчёт, версия 2", encoding="utf-8")
        (self.src / "new.txt").write_text("Новый файл", encoding="utf-8")
        (self.src / "docs" / "contract.txt").unlink()
        meta = self.mgr.create_backup(self.src, PASSWORD, incremental=True)
        self.assertEqual(meta["stored_count"], 2)
        self.assertEqual(meta["deleted"], ["docs/contract.txt"])
        self.mgr.restore(meta["id"], PASSWORD, self.out)
        self.assertEqual(tree(self.src), tree(self.out))

    def test_06_restore_older_version(self):
        """Из старой копии восстанавливается старая версия файла."""
        first = self.mgr.create_backup(self.src, PASSWORD)
        (self.src / "report.txt").write_text("Испорченный файл", encoding="utf-8")
        self.mgr.create_backup(self.src, PASSWORD, incremental=True)
        self.mgr.restore(first["id"], PASSWORD, self.out, selected=["report.txt"])
        self.assertEqual((self.out / "report.txt").read_text(encoding="utf-8"),
                         "Конфиденциальный отчёт")
        self.assertEqual(len(tree(self.out)), 1)

    def test_07_incremental_without_full(self):
        """Инкрементная копия без полной — понятная ошибка."""
        with self.assertRaises(BackupError):
            self.mgr.create_backup(self.src, PASSWORD, incremental=True)

    def test_08_missing_chain_file_reported(self):
        """Если удалена полная копия, восстановление инкрементной сообщает об ошибке."""
        full = self.mgr.create_backup(self.src, PASSWORD)
        (self.src / "new.txt").write_text("x", encoding="utf-8")
        inc = self.mgr.create_backup(self.src, PASSWORD, incremental=True)
        (self.dst / f"backup_{full['id']}.data.enc").unlink()
        report = self.mgr.restore(inc["id"], PASSWORD, self.out)
        self.assertEqual(report["restored"], 1)
        self.assertEqual(len(report["errors"]), 3)

    def test_09_cleanup_keeps_last_chains(self):
        """Удаление старых копий оставляет N последних цепочек."""
        for _ in range(4):
            self.mgr.create_backup(self.src, PASSWORD)
        deleted = self.mgr.cleanup(PASSWORD, keep_full_chains=2)
        self.assertEqual(len(deleted), 2)
        self.assertEqual(len(self.mgr.list_backups()), 2)

    def test_10_log_levels_and_security_events(self):
        """Журнал хранит уровни событий; неверный пароль фиксируется как предупреждение."""
        meta = self.mgr.create_backup(self.src, PASSWORD)
        with self.assertRaises(DecryptionError):
            self.mgr.load_meta(meta["id"], "wrong-password")
        levels = [level for _, level, _ in self.mgr.read_log()]
        self.assertIn("OK", levels)
        self.assertIn("WARN", levels)

    def test_11_verify_report_details(self):
        """Отчёт о проверке содержит статус каждого файла."""
        meta = self.mgr.create_backup(self.src, PASSWORD)
        report = self.mgr.verify(meta["id"], PASSWORD)
        self.assertEqual(len(report["details"]), 3)
        self.assertTrue(all(d["status"] == "ok" for d in report["details"]))

    def test_12_dashboard_stats(self):
        """Статистика: инкрементная копия экономит место."""
        self.mgr.create_backup(self.src, PASSWORD)
        (self.src / "new.txt").write_text("x", encoding="utf-8")
        self.mgr.create_backup(self.src, PASSWORD, incremental=True)
        metas = [self.mgr.load_meta(i, PASSWORD) for i in self.mgr.list_backups()]
        stats = BackupManager.compute_stats(metas)
        self.assertEqual((stats["full"], stats["incremental"]), (1, 1))
        self.assertGreater(stats["saved_bytes"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
