-- Шаг 10: демонстрация — читатель пытается добавить (ошибка)
SET ROLE viewer_role;
INSERT INTO customers(full_name, email)
VALUES ('Взлом', 'hack@test.ru');
RESET ROLE;