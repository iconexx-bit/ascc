from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from ascc.schema.models import ScanRun


class ScannerParser(ABC):
    """Общий интерфейс парсера сканера. Ничего не знает о конкретном сканере."""

    @property
    @abstractmethod
    def scanner_name(self) -> str:
        """Имя сканера, как оно пишется в SARIF и в store."""

    @abstractmethod
    def parse(self, path: str | Path) -> ScanRun:
        """Разобрать файл вывода сканера в ScanRun."""

    @classmethod
    @abstractmethod
    def sniff(cls, data: dict | list) -> bool:
        """True, если разобранный JSON — вывод этого сканера."""
