CREATE OR REPLACE VIEW accounts_named AS SELECT id, name FROM accounts WHERE name <> '';
