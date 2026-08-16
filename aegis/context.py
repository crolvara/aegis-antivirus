"""Application context: wires config, engines and shields together."""

from __future__ import annotations

from aegis.config import Config, ensure_data_dirs
from aegis.core.hashdb import HashDB
from aegis.core.quarantine import Quarantine
from aegis.core.scanner import Scanner
from aegis.core.yara_engine import YaraEngine


class AppContext:
    def __init__(self) -> None:
        ensure_data_dirs()
        self.config = Config()
        self.hashdb = HashDB()
        self.yara = YaraEngine()
        self.quarantine = Quarantine()
        self.scanner = Scanner(self.config, self.hashdb, self.yara)
        # Shields are created by the GUI layer (they need UI callbacks).
        self.file_shield = None
        self.ransomware_shield = None

    def shutdown(self) -> None:
        if self.file_shield is not None:
            self.file_shield.stop()
        if self.ransomware_shield is not None:
            self.ransomware_shield.stop()
        self.hashdb.close()
