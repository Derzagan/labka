-- Шаг 2: менеджер — полный доступ
GRANT SELECT, INSERT, UPDATE, DELETE
    ON ALL TABLES IN SCHEMA public TO manager_role;
GRANT USAGE, SELECT
    ON ALL SEQUENCES IN SCHEMA public TO manager_role;