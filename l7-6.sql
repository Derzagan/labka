-- Шаг 6: демонстрация — менеджер (успех)
SET ROLE manager_role;
INSERT INTO customers(full_name, email)
VALUES ('Тест Менеджер', 'testmgr@test.ru');
RESET ROLE;