# Prism Backend

Flask-сервер мессенджера Prism.

## Локальный запуск

    pip install -r requirements.txt
    python app.py

Сервер поднимется на http://127.0.0.1:5000

## Эндпоинты

- POST /register — регистрация (JSON: nick, password)
- POST /login — вход (JSON: nick, password)
- GET /profile — профиль текущего пользователя (нужна сессия)
- POST /logout — выход
- GET /me — кто сейчас в сессии
