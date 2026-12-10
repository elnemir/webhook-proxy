# Webhook Proxy

Сервис принимает HTTP-запросы на вашем домене и отправляет их разным получателям по публичному пути. В админке можно добавлять, изменять и выключать маршруты без перезапуска и смотреть историю доставки.

## Запуск

```bash
cp .env.example .env
```

Укажите в `.env` свой `TARGET_URL` и замените демонстрационный `ADMIN_PASSWORD`. Запустите контейнер и отправьте контрольный запрос.

```bash
docker compose up --build -d
curl -fsS http://localhost:8000/healthz
curl -i 'http://localhost:8000/hook?source=demo' \
  -H 'Content-Type: application/json' --data-binary '{"ok":true}'
```

В админке откройте «Настройки» и добавьте маршруты. Например, укажите `/payments` для `https://billing.example/hooks/payment` и `/orders` для `https://orders.example/events`. По умолчанию остальные пути используют `TARGET_URL`. Если нужны только заданные пути, выключите маршрут по умолчанию. При включённых `SECRET_PATH` и `API_KEY` добавляйте к публичному пути префикс и передавайте `X-Api-Key`.

Админка доступна по адресу `http://localhost:8000/admin`. Введите пароль из `ADMIN_PASSWORD` в форме входа. Сессия действует до 8 часов или до рестарта. Для публичного доступа используйте HTTPS перед контейнером и задайте `ADMIN_COOKIE_SECURE=true`.

Интерфейс адаптируется к экрану. История открывается списком карточек на телефоне. Из деталей можно вернуться к той же выборке. Удаление маршрута и очистку истории нужно подтвердить.

## Тесты

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

[Архитектура и конфигурация](docs/ARCHITECTURE.md) · [Wiki](docs/wiki/00-overview.md) · [Редизайн админки в Figma](https://www.figma.com/design/TS921g6jdZSDG9X3iWRQV7?node-id=9-2)
