# Helix-CensorLess (PETS 2026) — Бесплатный Serverless-мост на Yandex Cloud Free Tier

Этот каталог содержит готовый **Zero-Trust Serverless Relay** для **Yandex Cloud Functions** (`1 000 000` бесплатных вызовов/мес) + **Yandex API Gateway WebSocket** (`100 000` бесплатных запросов/мес, домен `*.apigw.yandexcloud.net`, `0 ₽` на российский VPS, собственный домен **не нужен**).

## Принцип Zero-Trust
- В функции **НЕТ** вашего `AETHER_PSK` и **НЕТ** постквантовых ключей `HLX7` (`McEliece-348864` / `X25519` / `SPQR`).
- Функция проксирует только непрозрачные постквантовые блоки `Aether-Helix v6.0` к вашему доверенному зарубежному серверу (`2.26.137.58:8443`).
- Клиент (`pkg/aether/whitelist/censorless_ws.go`) автоматически батчит трафик в чанки до **96 КБ** (с разбивкой на WebSocket-фреймы `<= 30 КБ` под жёсткие лимиты Yandex API Gateway `128 КБ / 32 КБ`) и выполняет **Make-Before-Break Live Migration** каждые 50 минут до истечения 60-минутного TTL соединения.

## Быстрое развёртывание (3 команды `yc`)

1. Создайте функцию (`go121` или новее) из `handler.go` с переменными окружения:
   - `UPSTREAM_URL=https://2.26.137.58:8443/wt/v6`
   - `BRIDGE_TOKEN=<ваш_отдельный_токен_моста>`
2. Подставьте полученный `<FUNCTION_ID>` в `apigw-spec.yaml` и создайте шлюз:
   ```bash
   yc serverless api-gateway create --name helix-censorless --spec=apigw-spec.yaml
   ```
3. Выставите в Yandex Cloud Billing жёсткий бюджет-алерт, чтобы оставаться строго в пределах Free Tier (`0 ₽/мес`), и укажите выданный адрес `wss://<gateway-id>.apigw.yandexcloud.net/ws` в конфиге клиента `Helix-CensorLess`.
