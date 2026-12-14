INSERT INTO permissions (resource, action) VALUES
    ('tenant', 'read'), ('tenant', 'manage'),
    ('user', 'read'), ('user', 'create'), ('user', 'update'), ('user', 'delete'),
    ('role', 'read'), ('role', 'create'), ('role', 'update'), ('role', 'assign'),
    ('permission', 'read'), ('permission', 'grant'),
    ('audit', 'read')
ON CONFLICT (resource, action) DO NOTHING;
