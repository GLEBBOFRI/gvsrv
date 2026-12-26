# GV.srv — Онлайн-панель управления OpenWrt (`gvsrv.detron.ru`)

Минималистичная веб-панель управления домашним OpenWrt-сервером в стиле `MySite` (`GV.`).

## Как устроено

- **Фронтенд** (`frontend/`) — статический SPA на GitHub Pages по адресу `https://gvsrv.detron.ru` (поддомен `CNAME gvsrv → glebbofri.github.io`, основной домен `detron.ru` не затрагивается).
- **Бэкенд** (`backend/`) — FastAPI + WebSocket PTY на OpenWrt (`/mnt/storage/apps/gvsrv`, порт `8095`).
- **Cloudflare Quick Tunnel Watchdog** (`backend/tunnel_watchdog.py`) — держит `cloudflared tunnel --url http://127.0.0.1:8095`, каждые 45 секунд проверяет реальную доступность туннеля снаружи (`GET /api/health`), при сбое или перезапуске автоматически поднимает новый туннель и мгновенно обновляет его адрес в закрытом GitHub Gist.
- **Фронтенд** при открытии читает актуальную ссылку из Gist (и прозрачно переподключается при смене туннеля). Из локальной сети также доступен прямой fallback: `http://192.168.1.1:8095`.

## Возможности

- **Обзор**: CPU по ядрам, температура (`k10temp`), RAM/Swap, диски (`/mnt/storage`, `/`), скорость WAN в реальном времени со sparkline-графиками, активные туннели (`GV.srv`, `GhostLog`, `stasuck`) и топ процессов.
- **VPN / Mihomo**:
  - Выбор активного узла в группах (`Прокси`, `YouTube`, `RU сайты`, `Автовыбор`), переключение `Rule / Global / Direct`, массовый тест пинга.
  - Загрузка нового конфига перетаскиванием `.yaml`, по URL подписки или вставкой YAML / base64 / `vless://` / `trojan://` / `vmess://` / `ss://` / `hy2://`.
  - **Умное слияние**: обновляет серверы и правила, сохраняя `tun`, `external-controller: 9090`, `dns` и `listeners` (`stasuck-llm`).
  - Обязательная проверка через `/usr/bin/mihomo -t` и diff до применения + авто-бэкапы и откат в 1 клик.
  - Сохранённые подписки и встроенный YAML-редактор.
- **Сервисы**: управление `/etc/init.d/*` (`mihomo`, `ghostlog`, `stasuck`, `stasuck-llm`, `filebrowser`, `ksmbd`, `dnsmasq` и др.) — старт, стоп, рестарт, автозапуск.
- **Логи**: просмотр и поиск по `logread`, `Mihomo`, `GV.srv`, `GhostLog`, `stasuck`, `dmesg`.
- **Сеть**: интерфейсы, клиенты LAN (DHCP + ARP), `ping` с роутера, перезапуск сети.
- **Терминал**: полноценный интерактивный PTY (`ash`) через WebSocket + быстрая консоль по `⌘K` / `Ctrl+K`.

## Деплой на OpenWrt

```bash
chmod +x deploy/deploy.sh
ROUTER_HOST=root@192.168.1.1 ./deploy/deploy.sh
```
