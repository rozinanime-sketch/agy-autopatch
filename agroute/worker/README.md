# Тестовый воркер для `agroute`

Нужен бесплатный аккаунт [Cloudflare](https://dash.cloudflare.com/sign-up) (карта не нужна) и Node.js.

## 1. Задеплоить

```sh
cd /home/alex/Проекты/agy-autopatch/agroute/worker
npx wrangler login    # откроется браузер — войди в свой аккаунт
npx wrangler deploy
```

В конце `wrangler` напечатает адрес вида:
```text
https://agroute-probe.<твой-поддомен>.workers.dev
```

## 2. (По желанию) Секрет

```sh
npx wrangler secret put RELAY_TOKEN
```

## 3. Проверить реальный PoP и страну выхода

```sh
curl -sS https://agroute-probe.<твой-поддомен>.workers.dev/trace
```

(Если задал секрет: `curl -sS -H "X-Relay-Token: <секрет>" https://.../trace`.)

Смотри поля:
- `worker_colo` — в каком дата-центре запустился воркер (например, `HEL`, `ARN`, `FRA`, `AMS`);
- `client_loc` — страна твоего подключения (`RU`);
- `loc` — страна **исходящего** запроса самого воркера.
