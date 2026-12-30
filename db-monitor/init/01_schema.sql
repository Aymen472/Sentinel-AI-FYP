-- MADE-UP records only. CNIC numbers start with 99999, which is not a real area code. Names are number codes.
CREATE TABLE citizens (
    cnic text PRIMARY KEY, full_name text NOT NULL, birth_date date NOT NULL,
    district text NOT NULL, phone text NOT NULL);
INSERT INTO citizens
SELECT '99999-' || lpad(i::text, 7, '0') || '-' || (i % 10), 'Test Citizen ' || i,
       date '1950-01-01' + (i * 37 % 20000), 'District ' || (i % 36 + 1), '0000-' || lpad(i::text, 7, '0')
FROM generate_series(1, 5000) i;

CREATE TABLE biometric_refs (cnic text PRIMARY KEY REFERENCES citizens, template_hash text NOT NULL);
INSERT INTO biometric_refs SELECT cnic, md5('made-up ' || cnic) FROM citizens;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
-- Accounts get their passwords from setup_db.py. No password is written in this file.
CREATE ROLE demo_service LOGIN;  -- the counter application: looks up one person at a time
CREATE ROLE demo_clerk LOGIN;    -- an office user: may read citizens, not biometrics
CREATE ROLE demo_admin LOGIN CREATEROLE;
GRANT USAGE ON SCHEMA public TO demo_service, demo_clerk, demo_admin;
GRANT SELECT ON citizens TO demo_service, demo_clerk, demo_admin;
GRANT UPDATE (phone) ON citizens TO demo_clerk;
