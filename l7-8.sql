-- Шаг 8: демонстрация — склад меняет остаток (успех)
SET ROLE warehouse_role;
UPDATE products SET stock_quantity = 50 WHERE id = 1;
RESET ROLE;