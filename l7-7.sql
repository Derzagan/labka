-- Шаг 7: демонстрация — склад меняет цену (ошибка — нет прав)
SET ROLE warehouse_role;
UPDATE products SET price = 1 WHERE id = 1;
RESET ROLE;