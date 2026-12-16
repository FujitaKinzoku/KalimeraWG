# Установка

Подготовка серверов, запуск установщика и первые шаги после него. Вопросы
установщика по порядку: [interactive-deploy.md](interactive-deploy.md).

English version: [install.en.md](install.en.md).

## 1. Подготовьте серверы

| | Что нужно |
|---|---|
| **ENTRY** | VPS в вашей стране с публичным IPv4. На нём запускается установщик |
| **EXIT** | зарубежная VPS с публичным IPv4 |
| **Резервный и третий EXIT** | по желанию: вторая и третья зарубежные VPS у других хостеров. Для запасного транспорта - по одному доменному имени с A-записью на адрес каждого EXIT |
| **FRONT** | по желанию: VPS с публичным IPv4 и доменом, A-запись которого указывает на этот сервер |
| **Система** | чистая Ubuntu 24.04 LTS на всех серверах |
| **Доступ** | к EXIT и FRONT: SSH-вход **по паролю** под root или под пользователем с `sudo` |
| **Время** | 20-40 минут для ENTRY + EXIT + FRONT; с резервным EXIT и запасным транспортом дольше, пока не измерялось |

Установщик ставит свой ключ на EXIT и FRONT через вход по паролю, а в конце сам
закрывает и root, и пароли. На ENTRY пароль не нужен: установка идёт локально
от root.

<details>
<summary><b>У сервера только пользователь с ключом, без пароля (типично для облаков)</b></summary>

Временно разрешите root вход по паролю. Под своим пользователем выполните:

```bash
sudo passwd root
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' | sudo tee /etc/ssh/sshd_config.d/01-bootstrap.conf
sudo sshd -t && sudo systemctl restart ssh
```

Не закрывая сессию, проверьте вход `ssh root@IP` по паролю с другого
компьютера. После установки удалите временный файл:

```bash
sudo rm /etc/ssh/sshd_config.d/01-bootstrap.conf && sudo systemctl restart ssh
```

Настройки установщика к тому времени уже действуют и перекрывают этот файл.

</details>

<details>
<summary><b>Подготовка CDN (только для FRONT через CDN)</b></summary>

1. A-запись домена источника, например `example.com`, указывает на FRONT.
2. CDN-ресурс: источник по HTTPS на этот домен, заголовок Host и SNI равны
   домену источника, кеширование выключено, разрешён метод GET.
3. Публичный домен CDN-ресурса, например `cdn.example.com`, указан в DNS по
   инструкции провайдера CDN.

</details>

## 2. Запустите установщик

На ENTRY от root (`sudo -i`, если вы вошли обычным пользователем):

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.0.0/install.sh | bash
```

Команда устанавливает закреплённый выпуск `v4.0.0`, а не текущее состояние
ветки `main`. Установщик спросит адреса и SSH-порты серверов, ваш публичный
SSH-ключ, режим маршрута для российского трафика, DNS, а также нужны ли
резервный EXIT, запасной транспорт, FRONT, SOCKS5 и Telegram. Адреса EXIT и
FRONT указывайте как IPv4, а не DNS-имена. Закрытый ключ вводить нельзя. Всё
выбранное ставится этим же запуском. Подробнее:
[docs/interactive-deploy.md](interactive-deploy.md).

<details>
<summary><b>Установка через Git с предварительным просмотром кода</b></summary>

```bash
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y git
git clone --branch v4.0.0 --depth 1 \
  https://github.com/FujitaKinzoku/KalimeraWG.git /root/KalimeraWG
cd /root/KalimeraWG
./deploy
```

</details>

Если установка прервалась, продолжите её с того же места:

```bash
cd /root/KalimeraWG && ./deploy --resume
```

## 3. Подключитесь

В конце установщик один раз покажет постоянные пароли учётных записей
`kalimera` и `root` каждого сервера. Сохраните их в менеджере паролей: повторно
они не показываются, а пароль `kalimera` спрашивает `sudo`.

Первого клиента установщик уже создал под именем, которое вы указали (по
умолчанию `vpn-user`). Конфиг AmneziaWG импортируется в приложение AmneziaVPN
или AmneziaWG и в роутер KeeneticOS, профиль VLESS - в клиент на Xray-core.

```bash
vpn-user list              # клиенты и порты профилей
vpn-user export ИМЯ        # конфиг клиента
vpn-user phone mobile      # новый клиент с профилем mobile/AWG3+
vless-user export initial  # первый VLESS-профиль; на ENTRY команда выполняется на FRONT
```

## 4. Проверьте

На ENTRY одна команда проверяет весь каскад: серверы, связи, DNS и CDN.

```bash
cascade-check
```

Ожидаемый итог: `FAIL 0`. На отдельном сервере то же показывают
`awg-health --strict` и `server-audit`.

## 5. Сохраните ключ восстановления

> [!IMPORTANT]
> Сохраните ключ восстановления вне серверов каскада: на ENTRY
> `controller-backup key`. Без него зашифрованную копию состояния не открыть
> никому, и потерянный ENTRY придётся ставить заново.

## Другой выпуск и прежние версии

`install.sh` ставит выпуск, закреплённый в нём самом. Другой выпуск задаёт
переменная `KALIMERA_VERSION`:

```bash
curl -fsSL https://raw.githubusercontent.com/FujitaKinzoku/KalimeraWG/v4.0.0/install.sh | KALIMERA_VERSION=v3.12.1 bash
```

Прежние выпуски остаются доступны по своим тегам на странице
[Releases](https://github.com/FujitaKinzoku/KalimeraWG/releases). Работающий
каскад переводится на новый выпуск командами из раздела
[«Обновление и обслуживание»](../README.md#обновление-и-обслуживание); перед
переходом прочитайте описание выпуска. Возврат работающего каскада на более
ранний выпуск на настоящих серверах не проверялся.
