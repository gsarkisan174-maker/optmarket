ОПТМАРКЕТ — обновлённая версия

1. Сделайте резервную копию store.db и папки uploads.
2. Замените server.js, index.html, app.js, style.css файлами из архива.
3. Не удаляйте store.db: сервер добавит колонку guest при необходимости и сохранит старые заказы.
4. Установите зависимости, если их ещё нет:
   npm install express express-session connect-sqlite3 sqlite3 bcryptjs helmet express-rate-limit multer dotenv
5. Проверьте .env: ADMIN_EMAIL, ADMIN_PASSWORD, SESSION_SECRET.
6. Запуск: node server.js

Клиент вводит только имя. Владелец входит через кнопку «Вход владельца» в окне ввода имени.
Гостевые пользователи сохраняются в users с guest=1, чтобы заказы были связаны с клиентом.
Старые товары автоматически НЕ удаляются. Если нужно очистить каталог, сначала сделайте backup,
затем вручную выполните UPDATE products SET active=0; это сохранит историю заказов.
