CREATE TABLE suppliers (
    id            SERIAL PRIMARY KEY,
    name          VARCHAR(150) NOT NULL,
    contact_email VARCHAR(150) NOT NULL UNIQUE,
    phone         VARCHAR(20)
);

CREATE TABLE products (
    id             SERIAL PRIMARY KEY,
    name           VARCHAR(200)  NOT NULL,
    category       VARCHAR(100)  NOT NULL,
    price          NUMERIC(12,2) NOT NULL CHECK (price > 0),
    stock_quantity INTEGER       NOT NULL DEFAULT 0
                       CHECK (stock_quantity >= 0),
    supplier_id    INTEGER       NOT NULL
                       REFERENCES suppliers(id) ON DELETE RESTRICT
);

CREATE TABLE customers (
    id                SERIAL PRIMARY KEY,
    full_name         VARCHAR(200) NOT NULL,
    email             VARCHAR(150) NOT NULL UNIQUE,
    phone             VARCHAR(20),
    registration_date DATE NOT NULL DEFAULT CURRENT_DATE
);

CREATE TABLE orders (
    id           SERIAL PRIMARY KEY,
    customer_id  INTEGER       NOT NULL
                     REFERENCES customers(id) ON DELETE RESTRICT,
    order_date   TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    status       VARCHAR(50)   NOT NULL DEFAULT 'в обработке'
                     CHECK (status IN (
                         'в обработке','подтверждён',
                         'отправлен','доставлен','отменён')),
    total_amount NUMERIC(14,2) NOT NULL DEFAULT 0
                     CHECK (total_amount >= 0)
);

CREATE TABLE order_items (
    id             SERIAL PRIMARY KEY,
    order_id       INTEGER       NOT NULL
                       REFERENCES orders(id) ON DELETE CASCADE,
    product_id     INTEGER       NOT NULL
                       REFERENCES products(id) ON DELETE RESTRICT,
    quantity       INTEGER       NOT NULL CHECK (quantity > 0),
    price_at_order NUMERIC(12,2) NOT NULL CHECK (price_at_order > 0)
);


INSERT INTO suppliers (name, contact_email, phone) VALUES
  ('Samsung Electronics RU', 'samsung@supply.ru', '+7-800-555-0101'),
  ('Apple Russia',           'apple@supply.ru',   '+7-800-555-0102'),
  ('Xiaomi CIS',             'xiaomi@supply.ru',  '+7-800-555-0103'),
  ('Sony Russia',            'sony@supply.ru',    '+7-800-555-0104'),
  ('LG Electronics',         'lg@supply.ru',      '+7-800-555-0105');

  INSERT INTO products (name, category, price, stock_quantity, supplier_id) VALUES
  ('Samsung Galaxy S24',       'Смартфоны',  89990, 25, 1),
  ('iPhone 15 Pro',            'Смартфоны', 129990,  3, 2),
  ('Xiaomi Redmi Note 13',     'Смартфоны',  22990, 40, 3),
  ('Samsung 4K TV 55"',        'Телевизоры', 79990, 10, 1),
  ('Sony Bravia 65"',          'Телевизоры',129990,  4, 4),
  ('LG OLED 55"',              'Телевизоры',149990,  2, 5),
  ('Apple MacBook Air M3',     'Ноутбуки',  129990,  8, 2),
  ('Samsung Galaxy Book4',     'Ноутбуки',   79990, 12, 1),
  ('Sony WH-1000XM5',          'Наушники',   29990, 30, 4),
  ('Apple AirPods Pro 2',      'Наушники',   24990,  4, 2),
  ('Xiaomi Smart Band 8',      'Носимые',     3990, 60, 3),
  ('Samsung Galaxy Watch 6',   'Носимые',    29990, 15, 1),
  ('Sony PlayStation 5',       'Игровые',    59990,  3, 4),
  ('Xiaomi Robot Vacuum S10',  'Умный дом',  34990, 18, 3),
  ('LG InstaView холодильник', 'Бытовая',   149990,  2, 5);


  INSERT INTO customers (full_name, email, phone, registration_date) VALUES
  ('Иванов Иван Иванович',     'ivanov@mail.ru',     '+7-900-111-0001','2023-01-15'),
  ('Петрова Анна Сергеевна',   'petrova@gmail.com',  '+7-900-111-0002','2023-03-22'),
  ('Сидоров Пётр Алексеевич',  'sidorov@yandex.ru',  '+7-900-111-0003','2023-05-10'),
  ('Козлова Мария Дмитриевна', 'kozlova@mail.ru',    '+7-900-111-0004','2023-07-01'),
  ('Новиков Алексей Игоревич', 'novikov@gmail.com',  '+7-900-111-0005','2023-08-19'),
  ('Морозова Елена Павловна',  'morozova@yandex.ru', '+7-900-111-0006','2023-09-05'),
  ('Волков Дмитрий Николаевич','volkov@mail.ru',     '+7-900-111-0007','2023-10-12'),
  ('Лебедева Ольга Викторовна','lebedeva@gmail.com', '+7-900-111-0008','2024-01-08'),
  ('Соколов Андрей Юрьевич',  'sokolov@yandex.ru',  '+7-900-111-0009','2024-02-14'),
  ('Попова Наталья Олеговна',  'popova@mail.ru',     '+7-900-111-0010','2024-03-20'),
  ('Михайлов Сергей Борисович','mikhailov@gmail.com','+7-900-111-0011','2024-04-11'),
  ('Федорова Юлия Анатольевна','fedorova@yandex.ru', '+7-900-111-0012','2024-05-30');

  INSERT INTO orders (customer_id, order_date, status, total_amount) VALUES
  (1,  NOW()-INTERVAL '30 days', 'доставлен',    89990),
  (2,  NOW()-INTERVAL '25 days', 'доставлен',   129990),
  (3,  NOW()-INTERVAL '20 days', 'отправлен',    22990),
  (4,  NOW()-INTERVAL '15 days', 'подтверждён', 109980),
  (5,  NOW()-INTERVAL '10 days', 'доставлен',    59990),
  (6,  NOW()-INTERVAL '8 days',  'доставлен',    29990),
  (7,  NOW()-INTERVAL '5 days',  'в обработке',  79990),
  (8,  NOW()-INTERVAL '4 days',  'в обработке', 149990),
  (9,  NOW()-INTERVAL '3 days',  'в обработке',  24990),
  (10, NOW()-INTERVAL '2 days',  'подтверждён',  34990),
  (1,  NOW()-INTERVAL '1 day',   'в обработке',  29990),
  (2,  NOW()-INTERVAL '6 hours', 'подтверждён',  89990),
  (3,  NOW()-INTERVAL '2 hours', 'в обработке',  59990),
  (11, NOW()-INTERVAL '45 days', 'доставлен',   129990),
  (12, NOW()-INTERVAL '50 days', 'отменён',      22990);

  INSERT INTO order_items (order_id, product_id, quantity, price_at_order) VALUES
  (1,  1,  1, 89990), (2,  2,  1,129990), (3,  3,  1, 22990),
  (4,  1,  1, 89990), (4,  9,  1, 29990), (5,  13, 1, 59990),
  (6,  9,  1, 29990), (7,  8,  1, 79990), (8,  6,  1,149990),
  (9,  10, 1, 24990), (10, 14, 1, 34990), (11, 9,  1, 29990),
  (12, 1,  1, 89990), (13, 13, 1, 59990), (14, 7,  1,129990),
  (15, 3,  1, 22990), (1,  11, 2,  3990);