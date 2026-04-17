-- Шаг 4: поддержка — просмотр + смена статуса заказа
GRANT SELECT ON orders, order_items, customers, products
    TO customer_service_role;
GRANT UPDATE (status) ON orders TO customer_service_role;