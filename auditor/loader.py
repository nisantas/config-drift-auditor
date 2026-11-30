import json
from pathlib import Path
from typing import Any


def load_json_config(file_path: str | Path) -> dict[str, Any]:
    """JSON formatındaki konfigürasyon dosyasını okur ve sözlük olarak döndürür."""
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Konfigürasyon dosyası bulunamadı: {path}")

    if not path.is_file():
        raise ValueError(f"Beklenen yol bir dosya değil: {path}")

    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Geçersiz JSON formatı ({path}): {exc}") from exc
    except OSError as exc:
        raise OSError(f"Dosya okunurken bir hata oluştu ({path}): {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Konfigürasyon kök yapısı JSON nesnesi (dict) olmalı: {path}")

    return data