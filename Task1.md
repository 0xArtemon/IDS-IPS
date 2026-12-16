# Завдання 1: Встановлення та запуск Suricata (IDS/IPS)

## Конфігурація віртуальної машини

Практична робота виконується на віртуальній машині у VirtualBox з такими параметрами:
* **ОС:** Ubuntu 24.04
* **Ресурси:** 4096 MB RAM, 2 vCPU, диск 50 ГБ
* **Мережевий адаптер:** Bridged Adapter

---

## Крок 1. Встановлення Suricata та запуск сервісу

1. Встановлюємо базовий пакет для керування зовнішніми репозиторіями:
```bash
sudo apt-get install -y software-properties-common
```

2. Додаємо офіційний PPA-репозиторій OISF зі стабільною версією Suricata:
```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable
```

3. Оновлюємо локальний індекс пакетів системи:
```bash
sudo apt update
```

4. Встановлюємо систему виявлення вторгнень `suricata` та утиліту `jq` для зручного читання JSON-логів:
```bash
sudo apt install -y suricata jq
```

5. Додаємо сервіс Suricata в автозавантаження та одразу запускаємо його:
```bash
sudo systemctl enable --now suricata
```

6. Перевіряємо параметри збірки Suricata (підтримувані модулі та протоколи):
```bash
sudo suricata --build-info
```

7. Перевіряємо статус роботи демона (`active (running)` та версію `Suricata 8.0.9 RELEASE`):
```bash
sudo systemctl status suricata
```

<img width="1139" height="289" alt="image" src="https://github.com/user-attachments/assets/f835c863-af01-40c5-8812-524ae2fd0da4" />

---

## Крок 2. Налаштування конфігурації Suricata

1. Відкриваємо основний конфігураційний файл Suricata для редагування:
```bash
sudo nano /etc/suricata/suricata.yaml
```

2. У блоці `vars -> address-groups` задаємо власну підмережу моніторингу `HOME_NET` (у нашому випадку `"[192.168.1.0/24]"`):
```yaml
vars:
  address-groups:
    HOME_NET: "[192.168.1.0/24]"
```

<img width="792" height="609" alt="image" src="https://github.com/user-attachments/assets/5f957abd-7ab3-4caf-bcfb-73f07ab205dc" />

3. У секції захоплення пакетів `af-packet` вказуємо мережевий інтерфейс `enp0s3` та параметри захоплення/балансування потоку:
```yaml
af-packet:
  - interface: enp0s3
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    tpacket-v3: yes
```

<img width="817" height="484" alt="image" src="https://github.com/user-attachments/assets/d92ca841-7551-4179-bbfe-ed363e5f6e38" />

4. Перевіряємо синтаксис і коректність конфігурації перед перезапуском сервісу:
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

5. Перезапускаємо сервіс Suricata, щоб застосувати зміни конфігурації:
```bash
sudo systemctl restart suricata
```

---

## Крок 3. Завантаження та оновлення сигнатур Suricata

1. Завантажуємо актуальну базу сигнатур із репозиторію **Emerging Threats Open** за допомогою утиліти `suricata-update`:
```bash
sudo suricata-update
```

2. Переконуємося, що завантаження пройшло успішно (у виводі відображається завантаження архіву `emerging.rules.tar.gz` для Suricata 8.0.9 та підсумок `Loaded 69752 rules.`):

<img width="987" height="556" alt="image" src="https://github.com/user-attachments/assets/26d9c49c-28fc-4fea-9b72-d0b0950485cf" />

3. Перезапускаємо сервіс Suricata, щоб завантажені правила набули чинності:
```bash
sudo systemctl restart suricata
```

---

## Крок 4. Перевірка логів запуску та статистики Suricata

1. Переглядаємо останні записи системного журналу Suricata, щоб переконатися в коректному запуску рушія (режим IDS, ініціалізація виводів `fast.log`, `eve.json`, `stats.log`):
```bash
sudo tail /var/log/suricata/suricata.log
```

2. Відстежуємо статистику роботи та споживання пам'яті (`memuse`) у реальному часі через `stats.log`:
```bash
sudo tail -f /var/log/suricata/stats.log
```

<img width="1018" height="333" alt="image" src="https://github.com/user-attachments/assets/f8f5eac5-44ea-4a4e-98cf-61376554df4d" />

---

## Крок 5. Перевірка спрацювання вбудованих сигнатур Suricata

1. У першому терміналі запускаємо моніторинг журналу тривог у реальному часі:
```bash
sudo tail -f /var/log/suricata/fast.log
```

2. У другому терміналі виконуємо тестовий HTTP-запит до `http://testmyids.com/`:
```bash
curl [http://testmyids.com/](http://testmyids.com/)
```

3. Перевіряємо результат у `fast.log`: фіксується спрацювання вбудованої сигнатури `[1:2100498:7] GPL ATTACK_RESPONSE id check returned root` (`Classification: Potentially Bad Traffic`, `Priority: 2`).

<img width="1275" height="450" alt="image" src="https://github.com/user-attachments/assets/3bcc971e-5654-45a9-ba4d-dca2c570bd19" />

---

## Крок 6. Аналіз подій у форматі EVE JSON через `jq`

Журнал `/var/log/suricata/eve.json` записує події Suricata у структурованому форматі JSON (*Extensible Event Format*). За допомогою утиліти `jq` зручно фільтрувати конкретні типи подій у реальному часі.

1. Відстежуємо події статистики роботи та захоплення пакетів (`event_type == "stats"`), де видно `uptime`, `kernel_packets`, `kernel_drops` та лічильники `afpacket`:
```bash
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="stats")'
```

<img width="753" height="303" alt="image" src="https://github.com/user-attachments/assets/ef44f99b-fd53-41bd-b3c1-bac55796e54e" />

2. Відстежуємо події тривог (`event_type == "alert"`), де відображаються інтерфейс `in_iface`, `action`, `signature_id`, `signature`, `category` та `severity`:
```bash
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'
```

<img width="785" height="249" alt="image" src="https://github.com/user-attachments/assets/fa7aa288-cd83-4635-bd83-ed0d630e3d7a" />

---

## Крок 7. Створення, підключення та перевірка локальних правил Suricata

1. Відкриваємо файл локальних правил і додаємо два правила з презентації: на HTTP-трафік (`sid: 10001`) та на ICMP-пакети (`sid: 10002`):
```bash
sudo nano /var/lib/suricata/rules/local.rules
```

```suricata
alert http any any -> any any (msg: "do not read gossip during work"; flow: to_client, established; classtype: policy-violation; sid: 10001; rev: 1;)
alert icmp any any -> any any (msg: "finally pinged"; sid: 10002; rev: 1;)
```

<img width="1270" height="53" alt="image" src="https://github.com/user-attachments/assets/0302dd76-55d2-4b6b-be3d-239b88da52e3" />

2. Відкриваємо `/etc/suricata/suricata.yaml` і перевіряємо/вказуємо шлях до правил (`default-rule-path: /var/lib/suricata/rules`) та підключення `local.rules` у секції `rule-files`:
```bash
sudo nano /etc/suricata/suricata.yaml
```

```yaml
default-rule-path: /var/lib/suricata/rules

rule-files:
  - suricata.rules
  - local.rules
```

<img width="788" height="126" alt="image" src="https://github.com/user-attachments/assets/8743e9d9-5bdc-4177-a786-ddde7fa18da7" />

3. Запускаємо Suricata у verbose-режимі (`-v`) на інтерфейсі `enp0s3` і переконуємося, що оброблено 2 файли правил та завантажено правила без помилок (`0 rules failed`):
```bash
sudo suricata -c /etc/suricata/suricata.yaml -i enp0s3 -v
```

<img width="842" height="183" alt="image" src="https://github.com/user-attachments/assets/80a064f3-e7b0-4f87-a979-2fe4957a12c0" />

4. В іншому терміналі відкриваємо моніторинг `/var/log/suricata/fast.log` та генеруємо тестовий трафік (`ping` і HTTP-запит), щоб перевірити спрацювання локальних правил `do not read gossip during work` та `finally pinged`:
```bash
sudo tail -f /var/log/suricata/fast.log
```

```bash
ping -c 3 8.8.8.8
curl [http://testmyids.com/](http://testmyids.com/)
```

<img width="1293" height="210" alt="image" src="https://github.com/user-attachments/assets/de10b35e-4522-4c27-be2d-0ae69ba9d91d" />

---

## Крок 8. Розробка та перевірка власних правил Suricata

Для виконання додаткової частини завдання у `/var/lib/suricata/rules/local.rules` додано два власні правила з обмеженням частоти спрацювань (`threshold: type limit, track by_src, count 1, seconds 60`), щоб фіксувати першу активність від джерела без заспамлювання логів:

1. Відкриваємо файл локальних правил і додаємо правила `sid: 10003` (моніторинг SSH-з'єднань до ВМ на порт `22`) та `sid: 10004` (моніторинг TCP-звернень до порту бази даних `3306` на ВМ):
```bash
sudo nano /var/lib/suricata/rules/local.rules
```

```suricata
alert ssh any any -> $HOME_NET 22 (msg:"New SSH connection attempt to VM"; flow:to_server,established; threshold: type limit, track by_src, count 1, seconds 60; sid:10003; rev:1;)
alert tcp any any -> $HOME_NET 3306 (msg:"New DB interaction on port 3306"; flow:established; threshold: type limit, track by_src, count 1, seconds 60; sid:10004; rev:1;)
```

<img width="1280" height="82" alt="image" src="https://github.com/user-attachments/assets/80c28754-ea4b-4132-85bc-2a39acb5c8fb" />

2. Перевіряємо синтаксис конфігурації та перезапускаємо сервіс Suricata, щоб застосувати нові правила:
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml && sudo systemctl restart suricata
```

3. З основного комп'ютера (`192.168.1.129`) генеруємо тестовий трафік до віртуальної машини (`192.168.1.41`) на порти `22` (SSH) та `3306` (TCP):
```bash
ssh artemon@192.168.1.41
```

```powershell
Test-NetConnection -ComputerName 192.168.1.41 -Port 3306
```

4. Перевіряємо спрацювання обох правил у журналі `/var/log/suricata/eve.json` (фіксуються події `event_type: "alert"` з `signature_id: 10003` — `"New SSH connection attempt to VM"` та `signature_id: 10004` — `"New DB interaction on port 3306"` від `src_ip: "192.168.1.129"` до `dest_ip: "192.168.1.41"`):
```bash
sudo tail -f /var/log/suricata/eve.json | jq -c 'select(.event_type=="alert")'
```

<img width="1280" height="103" alt="image" src="https://github.com/user-attachments/assets/4993b103-a501-4a12-933f-c09b777fdfd9" />
