-- Шаг 9: демонстрация — поддержка меняет статус (успех)
SET ROLE customer_service_role;
UPDATE orders SET status = 'подтверждён' WHERE id = 7;
RESET ROLE;