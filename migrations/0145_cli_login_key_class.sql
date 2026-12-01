-- `dynodoc login --agent` (decisions 026 and 029): a CLI login request names the class of the key
-- it enrols. An agent key can hold only the content scopes, and only through an explicit
-- per-project grant made by its person; a person's key never can. Existing rows were person keys.
alter table cli_login_request
    add column key_class text not null default 'person' check (key_class in ('person', 'agent'));
