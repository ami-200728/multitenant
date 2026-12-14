-- Standalone PostgreSQL schema and demo dataset for the multi-tenant user-management API.
-- Safe to run repeatedly. Demo bcrypt passwords are for local/submission use only.
BEGIN;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    code TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS users_email_idx ON users (lower(email) text_pattern_ops);

CREATE TABLE IF NOT EXISTS memberships (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL REFERENCES users(id),
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);
CREATE INDEX IF NOT EXISTS memberships_user_idx ON memberships (user_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS memberships_tenant_display_name_idx
    ON memberships (tenant_id, lower(display_name) text_pattern_ops) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS roles_tenant_idx ON roles (tenant_id, id);

CREATE TABLE IF NOT EXISTS permissions (
    id BIGSERIAL PRIMARY KEY,
    resource TEXT NOT NULL,
    action TEXT NOT NULL,
    UNIQUE (resource, action)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    tenant_id UUID NOT NULL,
    role_id UUID NOT NULL,
    permission_id BIGINT NOT NULL REFERENCES permissions(id),
    PRIMARY KEY (tenant_id, role_id, permission_id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS role_permissions_permission_idx ON role_permissions (permission_id, tenant_id);

CREATE TABLE IF NOT EXISTS membership_roles (
    tenant_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, role_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES memberships(tenant_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS membership_roles_user_idx ON membership_roles (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash BYTEA PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL REFERENCES users(id),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS refresh_tokens_expiry_idx ON refresh_tokens (expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID REFERENCES tenants(id),
    actor_id UUID REFERENCES users(id),
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_logs_tenant_created_idx ON audit_logs (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_logs_actor_idx ON audit_logs (tenant_id, actor_id, created_at DESC);

INSERT INTO permissions (resource, action) VALUES
    ('tenant', 'read'), ('tenant', 'manage'),
    ('user', 'read'), ('user', 'create'), ('user', 'update'), ('user', 'delete'),
    ('role', 'read'), ('role', 'create'), ('role', 'update'), ('role', 'assign'),
    ('permission', 'read'), ('permission', 'grant'),
    ('audit', 'read')
ON CONFLICT (resource, action) DO NOTHING;

INSERT INTO tenants (id, name, code, status) VALUES
    ('11111111-1111-4111-8111-111111111111', 'Northwind Analytics', 'northwind-demo', 'active'),
    ('22222222-2222-4222-8222-222222222222', 'Contoso Research', 'contoso-demo', 'active'),
    ('33333333-3333-4333-8333-333333333333', 'Fabrikam Health', 'fabrikam-demo', 'active'),
    ('44444444-4444-4444-8444-444444444444', 'Adventure Works', 'adventure-demo', 'active'),
    ('55555555-5555-4555-8555-555555555555', 'Alpine Ski House', 'alpine-demo', 'active'),
    ('66666666-6666-4666-8666-666666666666', 'Tailspin Toys', 'tailspin-demo', 'active'),
    ('77777777-7777-4777-8777-777777777777', 'Woodgrove Bank', 'woodgrove-demo', 'active'),
    ('88888888-8888-4888-8888-888888888888', 'Litware Education', 'litware-demo', 'active'),
    ('99999999-9999-4999-8999-999999999999', 'Blue Yonder Airlines', 'blueyonder-demo', 'active'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'Wingtip Retail', 'wingtip-demo', 'active')
ON CONFLICT (id) DO NOTHING;

-- Login accounts: morgan.lee@example.test / Demo-Owner-2026!
-- The other four accounts use Demo-User-2026!
INSERT INTO users (id, email, password_hash, name) VALUES
    ('10000000-0000-4000-8000-000000000001', 'morgan.lee@example.test',
     '$2b$10$K8atPMgtovAFbhFa/Kj5ceFeY6BCK0uX.sg.CSMZmqMc/.ZGE7.WW', 'Morgan Lee'),
    ('10000000-0000-4000-8000-000000000002', 'alex.morgan@example.test',
     '$2b$10$f0GF4s9qyXFE4hr5l6d5y.bN0jOlww9QwK/vCnxj2/IlwfHjk3lsG', 'Alex Morgan'),
    ('10000000-0000-4000-8000-000000000003', 'jamie.chen@example.test',
     '$2b$10$NMet.bqkgjQC5WPhULxzheG5DfAbqfOSTQMhNF5qQLVNtWwt7OHH6', 'Jamie Chen'),
    ('10000000-0000-4000-8000-000000000004', 'samira.khan@example.test',
     '$2b$10$V8RQTYbq9pwHn8szx3d5T.5W6jwajrCLpBcKn7bHmUP0EzX58Z6W2', 'Samira Khan'),
    ('10000000-0000-4000-8000-000000000005', 'taylor.reed@example.test',
     '$2b$10$TGZxEHOjbPgGpgxeG1TkVeCzkgnUMjZAS1uGUvhlgvyx3bHzpJ2Ce', 'Taylor Reed')
ON CONFLICT (id) DO NOTHING;

-- Five global users each have four tenant-specific memberships (20 rows).
INSERT INTO memberships (tenant_id, user_id, display_name, status) VALUES
    ('11111111-1111-4111-8111-111111111111', '10000000-0000-4000-8000-000000000001', 'Morgan Lee', 'active'),
    ('11111111-1111-4111-8111-111111111111', '10000000-0000-4000-8000-000000000002', 'Alex Morgan', 'active'),
    ('22222222-2222-4222-8222-222222222222', '10000000-0000-4000-8000-000000000002', 'Alex Morgan', 'active'),
    ('22222222-2222-4222-8222-222222222222', '10000000-0000-4000-8000-000000000003', 'Jamie Chen', 'active'),
    ('33333333-3333-4333-8333-333333333333', '10000000-0000-4000-8000-000000000003', 'Jamie Chen', 'active'),
    ('33333333-3333-4333-8333-333333333333', '10000000-0000-4000-8000-000000000004', 'Samira Khan', 'active'),
    ('44444444-4444-4444-8444-444444444444', '10000000-0000-4000-8000-000000000004', 'Samira Khan', 'active'),
    ('44444444-4444-4444-8444-444444444444', '10000000-0000-4000-8000-000000000005', 'Taylor Reed', 'active'),
    ('55555555-5555-4555-8555-555555555555', '10000000-0000-4000-8000-000000000005', 'Taylor Reed', 'active'),
    ('55555555-5555-4555-8555-555555555555', '10000000-0000-4000-8000-000000000001', 'Morgan Lee', 'active'),
    ('66666666-6666-4666-8666-666666666666', '10000000-0000-4000-8000-000000000001', 'Morgan Lee', 'active'),
    ('66666666-6666-4666-8666-666666666666', '10000000-0000-4000-8000-000000000003', 'Jamie Chen', 'active'),
    ('77777777-7777-4777-8777-777777777777', '10000000-0000-4000-8000-000000000002', 'Alex Morgan', 'active'),
    ('77777777-7777-4777-8777-777777777777', '10000000-0000-4000-8000-000000000004', 'Samira Khan', 'active'),
    ('88888888-8888-4888-8888-888888888888', '10000000-0000-4000-8000-000000000003', 'Jamie Chen', 'active'),
    ('88888888-8888-4888-8888-888888888888', '10000000-0000-4000-8000-000000000005', 'Taylor Reed', 'active'),
    ('99999999-9999-4999-8999-999999999999', '10000000-0000-4000-8000-000000000004', 'Samira Khan', 'active'),
    ('99999999-9999-4999-8999-999999999999', '10000000-0000-4000-8000-000000000001', 'Morgan Lee', 'active'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', '10000000-0000-4000-8000-000000000005', 'Taylor Reed', 'active'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', '10000000-0000-4000-8000-000000000002', 'Alex Morgan', 'suspended')
ON CONFLICT (tenant_id, user_id) DO NOTHING;

-- Ten tenant-local viewer roles plus an analyst role in Northwind.
INSERT INTO roles (id, tenant_id, name, description) VALUES
    ('20000000-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000002', '22222222-2222-4222-8222-222222222222', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000003', '33333333-3333-4333-8333-333333333333', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000004', '44444444-4444-4444-8444-444444444444', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000005', '55555555-5555-4555-8555-555555555555', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000006', '66666666-6666-4666-8666-666666666666', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000007', '77777777-7777-4777-8777-777777777777', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000008', '88888888-8888-4888-8888-888888888888', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-000000000009', '99999999-9999-4999-8999-999999999999', 'viewer', 'View tenant and user records'),
    ('20000000-0000-4000-8000-00000000000a', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'viewer', 'View tenant records'),
    ('30000000-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111', 'analyst', 'Create users in Northwind Analytics')
ON CONFLICT (id) DO NOTHING;

-- 20 tenant-scoped permission grants across the 13-key permission catalog.
INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT seed.tenant_id, seed.role_id, p.id
FROM (VALUES
    ('11111111-1111-4111-8111-111111111111'::uuid, '20000000-0000-4000-8000-000000000001'::uuid, 'tenant', 'read'),
    ('11111111-1111-4111-8111-111111111111'::uuid, '20000000-0000-4000-8000-000000000001'::uuid, 'user', 'read'),
    ('22222222-2222-4222-8222-222222222222'::uuid, '20000000-0000-4000-8000-000000000002'::uuid, 'tenant', 'read'),
    ('22222222-2222-4222-8222-222222222222'::uuid, '20000000-0000-4000-8000-000000000002'::uuid, 'user', 'read'),
    ('33333333-3333-4333-8333-333333333333'::uuid, '20000000-0000-4000-8000-000000000003'::uuid, 'tenant', 'read'),
    ('33333333-3333-4333-8333-333333333333'::uuid, '20000000-0000-4000-8000-000000000003'::uuid, 'user', 'read'),
    ('44444444-4444-4444-8444-444444444444'::uuid, '20000000-0000-4000-8000-000000000004'::uuid, 'tenant', 'read'),
    ('44444444-4444-4444-8444-444444444444'::uuid, '20000000-0000-4000-8000-000000000004'::uuid, 'user', 'read'),
    ('55555555-5555-4555-8555-555555555555'::uuid, '20000000-0000-4000-8000-000000000005'::uuid, 'tenant', 'read'),
    ('55555555-5555-4555-8555-555555555555'::uuid, '20000000-0000-4000-8000-000000000005'::uuid, 'user', 'read'),
    ('66666666-6666-4666-8666-666666666666'::uuid, '20000000-0000-4000-8000-000000000006'::uuid, 'tenant', 'read'),
    ('66666666-6666-4666-8666-666666666666'::uuid, '20000000-0000-4000-8000-000000000006'::uuid, 'user', 'read'),
    ('77777777-7777-4777-8777-777777777777'::uuid, '20000000-0000-4000-8000-000000000007'::uuid, 'tenant', 'read'),
    ('77777777-7777-4777-8777-777777777777'::uuid, '20000000-0000-4000-8000-000000000007'::uuid, 'user', 'read'),
    ('88888888-8888-4888-8888-888888888888'::uuid, '20000000-0000-4000-8000-000000000008'::uuid, 'tenant', 'read'),
    ('88888888-8888-4888-8888-888888888888'::uuid, '20000000-0000-4000-8000-000000000008'::uuid, 'user', 'read'),
    ('99999999-9999-4999-8999-999999999999'::uuid, '20000000-0000-4000-8000-000000000009'::uuid, 'tenant', 'read'),
    ('99999999-9999-4999-8999-999999999999'::uuid, '20000000-0000-4000-8000-000000000009'::uuid, 'user', 'read'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'::uuid, '20000000-0000-4000-8000-00000000000a'::uuid, 'tenant', 'read'),
    ('11111111-1111-4111-8111-111111111111'::uuid, '30000000-0000-4000-8000-000000000001'::uuid, 'user', 'create')
) AS seed (tenant_id, role_id, resource, action)
JOIN permissions p ON p.resource = seed.resource AND p.action = seed.action
ON CONFLICT DO NOTHING;

-- 20 assignments, including one user with multiple roles and one suspended member without a role.
INSERT INTO membership_roles (tenant_id, user_id, role_id) VALUES
    ('11111111-1111-4111-8111-111111111111', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001'),
    ('11111111-1111-4111-8111-111111111111', '10000000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000001'),
    ('11111111-1111-4111-8111-111111111111', '10000000-0000-4000-8000-000000000002', '20000000-0000-4000-8000-000000000001'),
    ('22222222-2222-4222-8222-222222222222', '10000000-0000-4000-8000-000000000002', '20000000-0000-4000-8000-000000000002'),
    ('22222222-2222-4222-8222-222222222222', '10000000-0000-4000-8000-000000000003', '20000000-0000-4000-8000-000000000002'),
    ('33333333-3333-4333-8333-333333333333', '10000000-0000-4000-8000-000000000003', '20000000-0000-4000-8000-000000000003'),
    ('33333333-3333-4333-8333-333333333333', '10000000-0000-4000-8000-000000000004', '20000000-0000-4000-8000-000000000003'),
    ('44444444-4444-4444-8444-444444444444', '10000000-0000-4000-8000-000000000004', '20000000-0000-4000-8000-000000000004'),
    ('44444444-4444-4444-8444-444444444444', '10000000-0000-4000-8000-000000000005', '20000000-0000-4000-8000-000000000004'),
    ('55555555-5555-4555-8555-555555555555', '10000000-0000-4000-8000-000000000005', '20000000-0000-4000-8000-000000000005'),
    ('55555555-5555-4555-8555-555555555555', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000005'),
    ('66666666-6666-4666-8666-666666666666', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000006'),
    ('66666666-6666-4666-8666-666666666666', '10000000-0000-4000-8000-000000000003', '20000000-0000-4000-8000-000000000006'),
    ('77777777-7777-4777-8777-777777777777', '10000000-0000-4000-8000-000000000002', '20000000-0000-4000-8000-000000000007'),
    ('77777777-7777-4777-8777-777777777777', '10000000-0000-4000-8000-000000000004', '20000000-0000-4000-8000-000000000007'),
    ('88888888-8888-4888-8888-888888888888', '10000000-0000-4000-8000-000000000003', '20000000-0000-4000-8000-000000000008'),
    ('88888888-8888-4888-8888-888888888888', '10000000-0000-4000-8000-000000000005', '20000000-0000-4000-8000-000000000008'),
    ('99999999-9999-4999-8999-999999999999', '10000000-0000-4000-8000-000000000004', '20000000-0000-4000-8000-000000000009'),
    ('99999999-9999-4999-8999-999999999999', '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000009'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', '10000000-0000-4000-8000-000000000005', '20000000-0000-4000-8000-00000000000a')
ON CONFLICT DO NOTHING;

-- Ten expired hashes exercise the refresh-token table without adding usable tokens.
INSERT INTO refresh_tokens (token_hash, tenant_id, user_id, expires_at) VALUES
    (decode('c117e4a38af9ca7e5ea738e9640bc7a4002f19557ab3bf961e85b95c5725c8f8', 'hex'), '11111111-1111-4111-8111-111111111111', '10000000-0000-4000-8000-000000000001', now() - interval '10 days'),
    (decode('c0e1e5df4d412004cbeda324089ac36c846521b459bdf36799e6eb8d8f49c283', 'hex'), '22222222-2222-4222-8222-222222222222', '10000000-0000-4000-8000-000000000002', now() - interval '9 days'),
    (decode('377747c545f966af59d931488dd00704a531232589ed2fcf2f20dbd7444089e6', 'hex'), '33333333-3333-4333-8333-333333333333', '10000000-0000-4000-8000-000000000003', now() - interval '8 days'),
    (decode('fe1df4ed67846096c06eb8269cad59a808dafa03017b580bda2ffd2c2c55fdb3', 'hex'), '44444444-4444-4444-8444-444444444444', '10000000-0000-4000-8000-000000000004', now() - interval '7 days'),
    (decode('cd9551371db4364c40b6021946497d352fe655426ea688fce9ed8273225963f4', 'hex'), '55555555-5555-4555-8555-555555555555', '10000000-0000-4000-8000-000000000005', now() - interval '6 days'),
    (decode('59680660906e964fbe33088389235dae5e353a2f4088491fe4ae117345657955', 'hex'), '66666666-6666-4666-8666-666666666666', '10000000-0000-4000-8000-000000000001', now() - interval '5 days'),
    (decode('2efebe85fbe2f224d89e90c05900bb6121ea2b52d76bd334a3b72759b1040321', 'hex'), '77777777-7777-4777-8777-777777777777', '10000000-0000-4000-8000-000000000002', now() - interval '4 days'),
    (decode('8c97e1e9856bcde50aa12675acb52b09eb387ac618cfa4d8cd6f9e4410371117', 'hex'), '88888888-8888-4888-8888-888888888888', '10000000-0000-4000-8000-000000000003', now() - interval '3 days'),
    (decode('b638f321ae0931d37278678a20906bd8d6586c3ae45981d1898691da5ff9917d', 'hex'), '99999999-9999-4999-8999-999999999999', '10000000-0000-4000-8000-000000000004', now() - interval '2 days'),
    (decode('dc90fa7c465d7e2bccf326f5665c56c7d5f41fee39b941a9f9cfa4a88d5b7137', 'hex'), 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', '10000000-0000-4000-8000-000000000005', now() - interval '1 day')
ON CONFLICT (token_hash) DO NOTHING;

-- Fifteen sample events: ten tenant creations and five role assignments.
INSERT INTO audit_logs (tenant_id, actor_id, action, target_type, target_id, details, created_at)
SELECT seed.tenant_id, seed.actor_id, seed.action, seed.target_type, seed.target_id, seed.details, seed.created_at
FROM (VALUES
    ('11111111-1111-4111-8111-111111111111'::uuid, '10000000-0000-4000-8000-000000000001'::uuid, 'tenant.created', 'tenant', '11111111-1111-4111-8111-111111111111', '{"source":"database.sql"}'::jsonb, now() - interval '15 days'),
    ('22222222-2222-4222-8222-222222222222'::uuid, '10000000-0000-4000-8000-000000000002'::uuid, 'tenant.created', 'tenant', '22222222-2222-4222-8222-222222222222', '{"source":"database.sql"}'::jsonb, now() - interval '14 days'),
    ('33333333-3333-4333-8333-333333333333'::uuid, '10000000-0000-4000-8000-000000000003'::uuid, 'tenant.created', 'tenant', '33333333-3333-4333-8333-333333333333', '{"source":"database.sql"}'::jsonb, now() - interval '13 days'),
    ('44444444-4444-4444-8444-444444444444'::uuid, '10000000-0000-4000-8000-000000000004'::uuid, 'tenant.created', 'tenant', '44444444-4444-4444-8444-444444444444', '{"source":"database.sql"}'::jsonb, now() - interval '12 days'),
    ('55555555-5555-4555-8555-555555555555'::uuid, '10000000-0000-4000-8000-000000000005'::uuid, 'tenant.created', 'tenant', '55555555-5555-4555-8555-555555555555', '{"source":"database.sql"}'::jsonb, now() - interval '11 days'),
    ('66666666-6666-4666-8666-666666666666'::uuid, '10000000-0000-4000-8000-000000000001'::uuid, 'tenant.created', 'tenant', '66666666-6666-4666-8666-666666666666', '{"source":"database.sql"}'::jsonb, now() - interval '10 days'),
    ('77777777-7777-4777-8777-777777777777'::uuid, '10000000-0000-4000-8000-000000000002'::uuid, 'tenant.created', 'tenant', '77777777-7777-4777-8777-777777777777', '{"source":"database.sql"}'::jsonb, now() - interval '9 days'),
    ('88888888-8888-4888-8888-888888888888'::uuid, '10000000-0000-4000-8000-000000000003'::uuid, 'tenant.created', 'tenant', '88888888-8888-4888-8888-888888888888', '{"source":"database.sql"}'::jsonb, now() - interval '8 days'),
    ('99999999-9999-4999-8999-999999999999'::uuid, '10000000-0000-4000-8000-000000000004'::uuid, 'tenant.created', 'tenant', '99999999-9999-4999-8999-999999999999', '{"source":"database.sql"}'::jsonb, now() - interval '7 days'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'::uuid, '10000000-0000-4000-8000-000000000005'::uuid, 'tenant.created', 'tenant', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', '{"source":"database.sql"}'::jsonb, now() - interval '6 days'),
    ('11111111-1111-4111-8111-111111111111'::uuid, '10000000-0000-4000-8000-000000000001'::uuid, 'role.assigned', 'user', '10000000-0000-4000-8000-000000000001', '{"role_id":"20000000-0000-4000-8000-000000000001"}'::jsonb, now() - interval '5 days'),
    ('11111111-1111-4111-8111-111111111111'::uuid, '10000000-0000-4000-8000-000000000001'::uuid, 'role.assigned', 'user', '10000000-0000-4000-8000-000000000001', '{"role_id":"30000000-0000-4000-8000-000000000001"}'::jsonb, now() - interval '4 days'),
    ('22222222-2222-4222-8222-222222222222'::uuid, '10000000-0000-4000-8000-000000000002'::uuid, 'role.assigned', 'user', '10000000-0000-4000-8000-000000000002', '{"role_id":"20000000-0000-4000-8000-000000000002"}'::jsonb, now() - interval '3 days'),
    ('33333333-3333-4333-8333-333333333333'::uuid, '10000000-0000-4000-8000-000000000003'::uuid, 'role.assigned', 'user', '10000000-0000-4000-8000-000000000003', '{"role_id":"20000000-0000-4000-8000-000000000003"}'::jsonb, now() - interval '2 days'),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'::uuid, '10000000-0000-4000-8000-000000000005'::uuid, 'role.assigned', 'user', '10000000-0000-4000-8000-000000000005', '{"role_id":"20000000-0000-4000-8000-00000000000a"}'::jsonb, now() - interval '1 day')
) AS seed (tenant_id, actor_id, action, target_type, target_id, details, created_at)
WHERE NOT EXISTS (
    SELECT 1 FROM audit_logs existing
    WHERE existing.tenant_id = seed.tenant_id
      AND existing.action = seed.action
      AND existing.target_type = seed.target_type
      AND existing.target_id = seed.target_id
      AND existing.details = seed.details
);

COMMIT;
