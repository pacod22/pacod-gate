`tables.db` was made with these commands. Its tables have nothing to do with those of Pi-hole.

```sh
sqlite3 tables.db "
PRAGMA page_size = 1024;
CREATE TABLE plain (id INTEGER PRIMARY KEY, number INT, text TEXT);
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
INSERT INTO plain SELECT i, i * 1000003 - 150000000,
  replace(hex(zeroblob(iif(i % 10, 5, 3000 + i))), '00', 'x') FROM n;
CREATE TABLE pairs (\"right one\" INT, left INT, PRIMARY KEY (left)) WITHOUT ROWID;
WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 1999)
INSERT INTO pairs SELECT i * 7, i FROM n;"
```

`pihole.db` has tables with the names and columns that an export of Pi-hole 6 has, written by us for this
test, and as few of them as the import needs.

```sh
sqlite3 pihole.db "
CREATE TABLE \"group\" (id INTEGER PRIMARY KEY, enabled INT, name TEXT);
CREATE TABLE adlist (id INTEGER PRIMARY KEY, address TEXT, enabled INT, type INT);
CREATE TABLE domainlist (id INTEGER PRIMARY KEY, type INT, domain TEXT, enabled INT);
CREATE TABLE client (id INTEGER PRIMARY KEY, ip TEXT);
CREATE TABLE adlist_by_group (adlist_id INT, group_id INT, PRIMARY KEY (adlist_id, group_id)) WITHOUT ROWID;
CREATE TABLE domainlist_by_group (domainlist_id INT, group_id INT, PRIMARY KEY (domainlist_id, group_id)) WITHOUT ROWID;
CREATE TABLE client_by_group (client_id INT, group_id INT, PRIMARY KEY (client_id, group_id)) WITHOUT ROWID;
INSERT INTO \"group\" VALUES (0, 1, 'Default'), (1, 1, 'Kids room'), (2, 0, 'Off'), (3, 1, 'Üü'), (4, 1, 'kids-room');
INSERT INTO adlist VALUES (1, 'https://a.example/ads.txt', 1, 0), (2, 'https://a.example/ads.txt?x', 1, 0),
  (3, 'https://a.example/good.txt', 1, 1), (4, 'http://a.example/plain.txt', 1, 0), (5, 'https://a.example/off.txt', 0, 0),
  (6, 'https://a.example/lonely.txt', 1, 0), (7, 'https://a.example/new.txt', 1, 7);
INSERT INTO adlist_by_group VALUES (1, 0), (1, 1), (2, 1), (3, 3), (4, 0), (5, 0), (6, 2), (7, 0);
INSERT INTO domainlist VALUES (1, 0, 'both.example', 1), (2, 1, 'both.example', 1), (3, 1, 'kids.example', 1),
  (4, 3, '(\.|^)wild\.example$', 1), (5, 3, '^a.*z$;querytype=A,aaaa;invert', 1), (6, 3, 'x;reply=nxdomain', 1),
  (7, 3, 'y;reply=192.0.2.1', 1), (8, 3, 'z;querytype=!A', 1), (9, 3, 'w;future=1', 1), (10, 3, '(b)\1', 1),
  (11, 1, 'off.example', 0), (12, 1, 'lonely.example', 1), (13, 2, '^fine', 1), (14, 9, 'kind.example', 1),
  (15, 1, 'line' || char(10) || '[[rule]]', 1), (16, 3, '(\.|^)no.dot\.example$', 1);
INSERT INTO domainlist_by_group SELECT id, 0 FROM domainlist WHERE id NOT IN (3, 12);
INSERT INTO domainlist_by_group VALUES (2, 1), (3, 1), (3, 3), (12, 2);
INSERT INTO client VALUES (1, '192.0.2.1'), (2, '02:AA:00:00:00:01'), (3, '192.0.2.0/24'), (4, 'Laptop'), (5, ':eth1'),
  (6, '192.0.2.9'), (7, '192.0.2.10'), (8, 'not a client');
INSERT INTO client_by_group VALUES (1, 1), (2, 1), (2, 3), (3, 0), (4, 0), (4, 1), (5, 3), (6, 2), (7, 1), (7, 2), (8, 0);"
```
