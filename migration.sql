ALTER TABLE customers ADD COLUMN make TEXT NOT NULL DEFAULT '';
ALTER TABLE customers ADD COLUMN model TEXT NOT NULL DEFAULT '';
ALTER TABLE customers ADD COLUMN year TEXT NOT NULL DEFAULT '';
ALTER TABLE customers ADD COLUMN source_staff TEXT NOT NULL DEFAULT '';
ALTER TABLE customers ADD COLUMN commission REAL NOT NULL DEFAULT 0;
ALTER TABLE customers ADD COLUMN commission_paid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN monthly_target REAL NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS branches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name_ar TEXT NOT NULL,
  name_en TEXT NOT NULL DEFAULT '',
  address_ar TEXT NOT NULL DEFAULT '',
  map_url TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  sort INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS appointments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_id INTEGER NOT NULL REFERENCES customers(id),
  branch_id INTEGER NOT NULL REFERENCES branches(id),
  date TEXT NOT NULL,
  time TEXT NOT NULL,
  services TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'booked',
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  created_by TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_appt_slot ON appointments(branch_id, date, time) WHERE status <> 'cancelled';
CREATE INDEX IF NOT EXISTS idx_appt_date ON appointments(date);
