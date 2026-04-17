-- Функция триггера
CREATE OR REPLACE FUNCTION trg_decrease_stock()
RETURNS TRIGGER LANGUAGE plpgsql AS
$$
BEGIN
    IF (SELECT stock_quantity FROM products
        WHERE id = NEW.product_id) < NEW.quantity THEN
        RAISE EXCEPTION
            'Недостаточно товара id=%. Есть: %, нужно: %',
            NEW.product_id,
            (SELECT stock_quantity FROM products WHERE id = NEW.product_id),
            NEW.quantity;
    END IF;

    UPDATE products
    SET stock_quantity = stock_quantity - NEW.quantity
    WHERE id = NEW.product_id;

    RETURN NEW;
END;
$$;

-- Подключаем триггер
CREATE TRIGGER trg_order_item_decrease_stock
AFTER INSERT ON order_items
FOR EACH ROW
EXECUTE FUNCTION trg_decrease_stock();

-- Проверка: смотрим остаток ДО
SELECT id, name, stock_quantity FROM products WHERE id = 3;

-- Добавляем позицию (триггер сработает)
INSERT INTO order_items (order_id, product_id, quantity, price_at_order)
VALUES (5, 3, 2, 22990);

-- Смотрим остаток ПОСЛЕ (уменьшился на 2)
SELECT id, name, stock_quantity FROM products WHERE id = 3;