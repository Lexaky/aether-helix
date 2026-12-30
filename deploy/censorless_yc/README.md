# Helix-CensorLess (PETS 2026) — Zero-Trust Serverless Bridge на Yandex Cloud Free Tier

Этот каталог содержит готовый **Zero-Trust Serverless Relay** для **Yandex Cloud Functions** (`1 000 000` бесплатных вызовов/мес) + **Yandex API Gateway** (`100 000` бесплатных запросов/мес, домен `*.apigw.yandexcloud.net`).

## Принцип Zero-Trust и гарантии fail-closed (`OP-03`)
- В функции **НЕТ** вашего `AETHER_PSK`, ключей пользователей и постквантовых ключей `HLX9`/`HLXA`/`HLXB` (`X25519` + `ML-KEM-768` + `SPQR v2`).
- Функция проксирует только непрозрачный постквантовый шифротекст к фиксированному доверенному HTTPS-апстриму (`UPSTREAM_URL`, например `https://203.0.113.10:443/api/v2/xhttp`).
- **Fail-closed защита:**
  - `BRIDGE_TOKEN` **обязателен** (минимум 32 символа; рекомендуется `openssl rand -hex 32`). При пустом или коротком `BRIDGE_TOKEN` функция всегда возвращает `HTTP 500` и **никогда** не работает как открытый релей.
  - `UPSTREAM_URL` **обязателен**, строго `https://`, и не может указывать на loopback / RFC 1918 / link-local / metadata адреса; редиректы (`3xx`) и клиентский заголовок `X-Aether-Target` жёстко запрещены.
  - `UPSTREAM_CERT_SHA256` (рекомендуется для self-signed / Reality апстримов) проверяет 64-hex SHA-256 дайджест leaf-сертификата или SPKI. Если переменная задана с опечаткой или неверной длиной, функция падает fail-closed (`HTTP 500`), а не отключает pinning.
  - Размер тела запроса и ответа ограничен `4 MiB`.

## Быстрое развёртывание (3 команды `yc`)

1. Сгенерируйте криптостойкий `BRIDGE_TOKEN` и разверните функцию (`go121` или новее) из `handler.go` (пример с документационным IP RFC 5737 `203.0.113.10` — замените на свой домен/IP):
   ```bash
   export BRIDGE_TOKEN="$(openssl rand -hex 32)"
   yc serverless function create --name helix-censorless
   yc serverless function version create \
     --function-name helix-censorless \
     --runtime golang121 \
     --entrypoint handler.Handler \
     --memory 128m \
     --execution-timeout 30s \
     --source-path ./deploy/censorless_yc \
     --environment "UPSTREAM_URL=https://203.0.113.10:443/api/v2/xhttp,BRIDGE_TOKEN=${BRIDGE_TOKEN},UPSTREAM_CERT_SHA256=<64_HEX_SHA256_CERT_OR_SPKI_PIN>"
   ```
   > Примечание: передавайте `BRIDGE_TOKEN` через Yandex Lockbox (`--secret`) в продакшене, чтобы токен не сохранялся в истории команд.
2. Подставьте полученный `<FUNCTION_ID>` в `apigw-spec.yaml` и создайте шлюз:
   ```bash
   yc serverless api-gateway create --name helix-censorless --spec=deploy/censorless_yc/apigw-spec.yaml
   ```
3. Выставите в Yandex Cloud Billing жёсткий бюджет-алерт, чтобы оставаться строго в пределах Free Tier (`0 ₽/мес`), и передавайте заголовок `X-Censorless-Token: <BRIDGE_TOKEN>` на каждом HTTPS `POST` запросе клиента к `https://<gateway-id>.apigw.yandexcloud.net/sync` (маршрут `/ws` намеренно отключён, так как Yandex API Gateway не передаёт HTTP-заголовки аутентификации в фреймах `MESSAGE`/`DISCONNECT`).
