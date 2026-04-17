CREATE OR REPLACE PROCEDURE place_order(
    IN  p_customer_id INTEGER,
    IN  p_product_ids INTEGER[],
    IN  p_quantities  INTEGER[],
    OUT p_order_id    INTEGER,
    OUT p_total       NUMERIC
)
LANGUAGE plpgsql AS
$$
DECLARE
    v_i     INTEGER;
    v_price NUMERIC(12,2);
    v_stock INTEGER;
BEGIN
    INSERT INTO orders (customer_id, status, total_amount)
    VALUES (p_customer_id, 'в обработке', 0)
    RETURNING id INTO p_order_id;

    p_total := 0;

    FOR v_i IN 1..array_length(p_product_ids,1) LOOP
        SELECT price, stock_quantity INTO v_price, v_stock
        FROM products WHERE id = p_product_ids[v_i]
        FOR UPDATE;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'Товар id=% не найден', p_product_ids[v_i];
        END IF;

        IF v_stock < p_quantities[v_i] THEN
            RAISE EXCEPTION 'Нехватка товара id=%. Есть: %, нужно: %',
                p_product_ids[v_i], v_stock, p_quantities[v_i];
        END IF;

        INSERT INTO order_items (order_id, product_id, quantity, price_at_order)
        VALUES (p_order_id, p_product_ids[v_i], p_quantities[v_i], v_price);

        p_total := p_total + v_price * p_quantities[v_i];
    END LOOP;

    UPDATE orders SET total_amount = p_total WHERE id = p_order_id;

EXCEPTION
    WHEN OTHERS THEN RAISE;
END;
$$;

-- Вызов процедуры
DO $$
DECLARE
    v_order_id INTEGER;
    v_total    NUMERIC;
BEGIN
    CALL place_order(
        p_customer_id => 4,
        p_product_ids => ARRAY[11, 12],
        p_quantities  => ARRAY[1, 1],
        p_order_id    => v_order_id,
        p_total       => v_total
    );
    RAISE NOTICE 'Заказ №% создан, итого: % руб.', v_order_id, v_total;
END;
$$;