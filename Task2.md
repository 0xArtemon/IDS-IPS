# Завдання 2: Детекція атак у Suricata (Kali → Ubuntu 24.04)

## Опис стенду та параметри віртуальних машин

Лабораторна робота виконується у VirtualBox на двох віртуальних машинах, об'єднаних в ізольовану внутрішню мережу `intnet` (`192.168.56.0/24`). Обидві ВМ також мають перший адаптер `Bridged Adapter` для завантаження пакетів та оновлення сигнатур.

| Роль | ОС | Ресурси | Мережа (`Bridged`) | Мережа (`intnet`) |
| --- | --- | --- | --- | --- |
| Атакуючий | Kali Linux 2026.3 | 8192 MB RAM, 4 vCPU, 80 GB | `eth0`: `192.168.1.109/24` | `eth1`: `192.168.56.11/24` |
| Ціль + сенсор | Ubuntu 24.04 | 4096 MB RAM, 2 vCPU, 50 GB | `enp0s3`: `192.168.1.41/24` | `enp0s8`: `192.168.56.12/24` |

## Встановлення та налаштування Suricata на Ubuntu 24.04 LTS

```bash
sudo add-apt-repository ppa:oisf/suricata-stable
sudo apt update
sudo apt install -y suricata jq
```

Визначаємо інтерфейс внутрішньої мережі цілі (`enp0s8` — `192.168.56.12/24`) та прописуємо цільову мережу в `HOME_NET` і інтерфейс у секції `af-packet` у `/etc/suricata/suricata.yaml`:

```bash
ip a
sudo nano /etc/suricata/suricata.yaml
```

```yaml
vars:
  address-groups:
    HOME_NET: "[192.168.56.0/24]"

af-packet:
  - interface: enp0s8
```

<img width="1271" height="289" alt="image" src="https://github.com/user-attachments/assets/28508f53-621e-43c9-8d20-98f89ac0fce0" />
<img width="1270" height="454" alt="image" src="https://github.com/user-attachments/assets/7e715ab6-eae7-4d98-ba23-f697550352cc" />

Оновлюємо набір правил Emerging Threats Open, перевіряємо конфігурацію та запускаємо Suricata в IDS-режимі через `systemd`:

```bash
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl enable --now suricata
sudo systemctl status suricata
```

<img width="1144" height="197" alt="image" src="https://github.com/user-attachments/assets/dd348ca9-0e4b-4a46-8046-33d1a433b537" />

Моніторинг алертів у реальному часі ведеться через `fast.log` або структурований `eve.json` за допомогою `jq`:

```bash
sudo tail -f /var/log/suricata/fast.log
```

```bash
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'
```

<img width="1295" height="256" alt="image" src="https://github.com/user-attachments/assets/12c6c6f3-1f8e-4eea-bcf5-74ef3bb6b103" />

## Атака 1 — Розвідка: Nmap сканування

З вузла Kali Linux (`192.168.56.11`) виконується розвідка цільової машини Ubuntu 24.04 (`192.168.56.12`) у двох режимах: спочатку сканування портів, версій сервісів та ОС (`-sS -sV -O -T4`), а потім повне агресивне сканування всіх 65535 портів (`-sS -A -T4 -p-`):

```bash
nmap -sS -sV -O -T4 192.168.56.12
nmap -sS -A -T4 -p- 192.168.56.12
```

**Детекція в Suricata:** під час сканування фіксуються алерти декодерів протоколів та TCP/ICMP-параметрів (`SURICATA Applayer Mismatch protocol both directions`, `SURICATA ICMPv4 unknown code`, `SURICATA TCP wscale over maximum`), а при повному скануванні `-A -p-` додатково з'являється `SURICATA Applayer Detect protocol only one direction`.

**Висновок:** обидва сканування залишають помітні сліди в `fast.log` (`192.168.56.11` → `192.168.56.12`), але повний прогін `-sS -A -T4 -p-` охоплює весь діапазон портів і генерує ширший набір протокольних аномалій. Навіть без спрацювання окремих правил категорії `scan` сенсор фіксує нетипову поведінку зондів у мережевому трафіку.
