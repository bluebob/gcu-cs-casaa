-- create_detail_table.sql
-- Run this script on pgdb1.admin.example.com against the 'results' database
-- using a user with create permissions (e.g., terraform).

CREATE TABLE IF NOT EXISTS detail (
    id                  serial    primary key,
    run_id              uuid                  not null,
    scanner             text                  not null,
    llm_source          text                  not null,
    language            text                  not null,
    cve_id              text                  not null,
    base_image          text                  not null,
    is_baseline         boolean default false not null,
    notes               text,
    found               text[]
);

GRANT ALL PRIVILEGES ON TABLE detail TO results_app;
GRANT USAGE, SELECT ON SEQUENCE detail_id_seq TO results_app;
