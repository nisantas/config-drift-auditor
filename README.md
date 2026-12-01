

```markdown
# Config Drift & Baseline Auditor

[![codecov](https://codecov.io/gh/nisantas/config-drift-auditor/branch/main/graph/badge.svg)](https://codecov.io/gh/nisantas/config-drift-auditor)

[English](#english) | [Türkçe](#türkçe)

---

## English

A modular Python CLI tool that compares current network and system configurations against an approved baseline, detects added, removed, or modified settings, scores security and policy drift, and exports audit reports.

### Key Features

- **Baseline vs. Current Diffing:** Detects added, removed, and modified configuration keys as well as firewall rule changes matched by rule ID.
- **Security & Policy Scoring:** Flags risky changes such as enabling Telnet, weak SNMP community strings (`public`/`private`), unauthorized VLAN access on SSH, or removed `DENY` / risky `ALLOW` firewall rules.
- **Severity & Risk Summary:** Categorizes findings into `CRITICAL`, `HIGH`, `MEDIUM`, and `LOW` with an overall compliance status and total risk score.
- **Flexible Reporting:** Prints a structured console summary and optionally exports JSON or Markdown reports.

### Installation

```bash
git clone https://github.com/nisantas/config-drift-auditor.git
cd config-drift-auditor
```

### Usage

Run a baseline audit using the sample configurations:

```bash
python main.py
```

Export JSON and Markdown reports and use `--strict` to exit with code `1` on drift:

```bash
python main.py \
  --baseline examples/baseline.json \
  --current examples/current.json \
  --json-out reports/audit.json \
  --md-out reports/audit.md \
  --strict
```

### Sample Output

```text
================================================================
CONFIG DRIFT & BASELINE AUDIT REPORT
================================================================
Device       : core-sw-01
Baseline     : examples/baseline.json
Current      : examples/current.json
Status       : FAIL (CRITICAL DRIFT)
Risk Score   : 48
Severities   : CRITICAL=3 | HIGH=2 | MEDIUM=2 | LOW=0
----------------------------------------------------------------
[1] [CRITICAL] (Score: 10) services.telnet.enabled (CHANGED)
    Reason : Güvensiz Telnet servisi aktif hale getirilmiş.
    Old    : False
    New    : True
...
```

### Project Structure

```text
config-drift-auditor/
├── auditor/
│   ├── __init__.py
│   ├── loader.py
│   ├── differ.py
│   ├── policy.py
│   └── reporter.py
├── examples/
│   ├── baseline.json
│   └── current.json
├── main.py
├── .gitignore
├── LICENSE
└── README.md
```

### Development

To run tests locally, install the development dependencies and run `pytest`:

```bash
pip install -e .[dev]
pytest
```

### License

MIT License. See [LICENSE](LICENSE) for details.

---

## Türkçe

Mevcut ağ ve sistem yapılandırmalarını onaylı bir temel yapılandırma (`baseline`) ile karşılaştıran; eklenen, silinen veya değişen ayarları tespit eden, güvenlik ve politika sapmalarını puanlayan ve denetim raporları üreten modüler bir Python CLI aracı.

### Öne Çıkan Özellikler

- **Baseline ve Mevcut Yapılandırma Karşılaştırma:** Eklenen, kaldırılan veya değişen yapılandırma alanlarını ve kural ID'sine göre eşleştirilen güvenlik duvarı kural değişikliklerini tespit eder.
- **Güvenlik ve Politika Puanlaması:** Telnet'in aktif edilmesi, zayıf SNMP community değerleri (`public`/`private`), SSH erişim listesine yetkisiz VLAN eklenmesi veya `DENY` kurallarının kaldırılması / riskli `ALLOW` kuralları eklendiğinde uyarı üretir.
- **Önem Seviyesi ve Risk Özeti:** Bulguları `CRITICAL`, `HIGH`, `MEDIUM` ve `LOW` seviyelerine ayırır; genel uyum durumunu ve toplam risk skorunu hesaplar.
- **Esnek Raporlama:** Terminale okunaklı bir özet basar ve isteğe bağlı olarak JSON veya Markdown formatında rapor kaydeder.

### Kurulum

```bash
git clone https://github.com/nisantas/config-drift-auditor.git
cd config-drift-auditor
```

### Kullanım

Örnek yapılandırmalarla temel denetimi çalıştırmak için:

```bash
python main.py
```

JSON ve Markdown raporları dışa aktarmak ve sapma tespit edildiğinde çıkış kodunu `1` yapmak için `--strict` parametresini kullanabilirsin:

```bash
python main.py \
  --baseline examples/baseline.json \
  --current examples/current.json \
  --json-out reports/audit.json \
  --md-out reports/audit.md \
  --strict
```

### Örnek Çıktı

```text
================================================================
CONFIG DRIFT & BASELINE AUDIT REPORT
================================================================
Device       : core-sw-01
Baseline     : examples/baseline.json
Current      : examples/current.json
Status       : FAIL (CRITICAL DRIFT)
Risk Score   : 48
Severities   : CRITICAL=3 | HIGH=2 | MEDIUM=2 | LOW=0
----------------------------------------------------------------
[1] [CRITICAL] (Score: 10) services.telnet.enabled (CHANGED)
    Reason : Güvensiz Telnet servisi aktif hale getirilmiş.
    Old    : False
    New    : True
...
```

### Proje Yapısı

```text
config-drift-auditor/
├── auditor/
│   ├── __init__.py
│   ├── loader.py
│   ├── differ.py
│   ├── policy.py
│   └── reporter.py
├── examples/
│   ├── baseline.json
│   └── current.json
├── main.py
├── .gitignore
├── LICENSE
└── README.md
```

### Lisans

MIT Lisansı. Detaylar için [LICENSE](LICENSE) dosyasına bakın.
```

