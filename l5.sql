EXPLAIN ANALYZE
SELECT p.name, SUM(oi.quantity) AS sold
FROM orders o
JOIN order_items oi ON oi.order_id = o.id
JOIN products p ON p.id = oi.product_id
WHERE o.status = 'доставлен'
  AND o.order_date >= NOW() - INTERVAL '60 days'
GROUP BY p.id, p.name
ORDER BY sold DESC LIMIT 10;
