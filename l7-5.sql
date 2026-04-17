-- Шаг 5: читатель — только SELECT
GRANT SELECT ON ALL TABLES IN SCHEMA public TO viewer_role;
REVOKE INSERT, UPDATE, DELETE
    ON ALL TABLES IN SCHEMA public FROM viewer_role;