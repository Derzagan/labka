-- Шаг 3: склад — только обновление остатков
GRANT SELECT ON products TO warehouse_role;
GRANT UPDATE (stock_quantity) ON products TO warehouse_role;