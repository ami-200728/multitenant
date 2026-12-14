package repository

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"multitenant/internal/domain"
)

var ErrNotFound = errors.New("not found")
var ErrConflict = errors.New("conflict")
var ErrUnauthenticated = errors.New("unauthenticated")

type Postgres struct {
	DB *sql.DB
}

func (p *Postgres) CreateTenant(ctx context.Context, name, code, ownerEmail, passwordHash, ownerName string) (domain.Tenant, error) {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return domain.Tenant{}, err
	}
	defer tx.Rollback()

	tenantID, err := newID()
	if err != nil {
		return domain.Tenant{}, err
	}
	ownerID, err := newID()
	if err != nil {
		return domain.Tenant{}, err
	}
	var tenant domain.Tenant
	err = tx.QueryRowContext(ctx, `INSERT INTO tenants (id,name,code,status)
		VALUES ($1,$2,$3,'active') RETURNING id::text,name,code,status,created_at`,
		tenantID, name, code).Scan(&tenant.ID, &tenant.Name, &tenant.Code, &tenant.Status, &tenant.CreatedAt)
	if err != nil {
		return tenant, mapDBError(err)
	}

	err = tx.QueryRowContext(ctx, `INSERT INTO users (id,email,password_hash,name)
		VALUES ($1,lower($2),$3,$4) ON CONFLICT (email) DO UPDATE SET email=EXCLUDED.email
		RETURNING id::text`, ownerID, ownerEmail, passwordHash, ownerName).Scan(&ownerID)
	if err != nil {
		return tenant, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO memberships (tenant_id,user_id,display_name)
		VALUES ($1,$2,$3)`, tenant.ID, ownerID, ownerName); err != nil {
		return tenant, mapDBError(err)
	}
	roleID, err := newID()
	if err != nil {
		return tenant, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO roles (id,tenant_id,name,description)
		VALUES ($1,$2,'owner','Tenant owner')`, roleID, tenant.ID); err != nil {
		return tenant, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO role_permissions (tenant_id,role_id,permission_id)
		SELECT $1,$2,id FROM permissions`, tenant.ID, roleID); err != nil {
		return tenant, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO membership_roles (tenant_id,user_id,role_id)
		VALUES ($1,$2,$3)`, tenant.ID, ownerID, roleID); err != nil {
		return tenant, err
	}
	if err = insertAudit(ctx, tx, tenant.ID, ownerID, "tenant.created", "tenant", tenant.ID, map[string]string{"code": code}); err != nil {
		return tenant, err
	}
	return tenant, tx.Commit()
}

func (p *Postgres) UpdateTenant(ctx context.Context, tenantID, name, code, status, actorID string) (domain.Tenant, error) {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return domain.Tenant{}, err
	}
	defer tx.Rollback()
	var tenant domain.Tenant
	err = tx.QueryRowContext(ctx, `UPDATE tenants SET
		name=COALESCE(NULLIF($2,''),name), code=COALESCE(NULLIF($3,''),code),
		status=COALESCE(NULLIF($4,''),status), updated_at=now()
		WHERE id=$1 RETURNING id::text,name,code,status,created_at`,
		tenantID, name, code, status).
		Scan(&tenant.ID, &tenant.Name, &tenant.Code, &tenant.Status, &tenant.CreatedAt)
	if err != nil {
		return domain.Tenant{}, mapDBError(err)
	}
	details := map[string]string{}
	if name != "" {
		details["name"] = name
	}
	if code != "" {
		details["code"] = code
	}
	if status != "" {
		details["status"] = status
	}
	if actorID == "" {
		details["actor"] = "platform_admin"
	}
	if err = insertAudit(ctx, tx, tenantID, actorID, "tenant.updated", "tenant", tenantID, details); err != nil {
		return domain.Tenant{}, err
	}
	return tenant, tx.Commit()
}

func (p *Postgres) GetTenant(ctx context.Context, tenantID string) (domain.Tenant, error) {
	var t domain.Tenant
	err := p.DB.QueryRowContext(ctx, `SELECT id::text,name,code,status,created_at FROM tenants WHERE id=$1`, tenantID).
		Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt)
	return t, mapDBError(err)
}

func (p *Postgres) Authenticate(ctx context.Context, email, tenantCode string) (userID, hash, tenantID string, err error) {
	err = p.DB.QueryRowContext(ctx, `SELECT u.id::text,u.password_hash,t.id::text
		FROM users u JOIN memberships m ON m.user_id=u.id
		JOIN tenants t ON t.id=m.tenant_id
		WHERE lower(u.email)=lower($1) AND t.code=$2
		AND t.status='active' AND m.status='active' AND m.deleted_at IS NULL`,
		email, tenantCode).Scan(&userID, &hash, &tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrUnauthenticated
	}
	return
}

func (p *Postgres) StoreRefreshToken(ctx context.Context, token string, principal domain.Principal, expires time.Time) error {
	hash := sha256.Sum256([]byte(token))
	_, err := p.DB.ExecContext(ctx, `INSERT INTO refresh_tokens(token_hash,tenant_id,user_id,expires_at)
		VALUES($1,$2,$3,$4)`, hash[:], principal.TenantID, principal.UserID, expires)
	return err
}

func (p *Postgres) ConsumeRefreshToken(ctx context.Context, token string) (domain.Principal, error) {
	hash := sha256.Sum256([]byte(token))
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return domain.Principal{}, err
	}
	defer tx.Rollback()
	var principal domain.Principal
	var expires time.Time
	err = tx.QueryRowContext(ctx, `DELETE FROM refresh_tokens WHERE token_hash=$1
		RETURNING tenant_id::text,user_id::text,expires_at`, hash[:]).
		Scan(&principal.TenantID, &principal.UserID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return domain.Principal{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.Principal{}, err
	}
	if time.Now().After(expires) {
		return domain.Principal{}, ErrUnauthenticated
	}
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM tenants t JOIN memberships m ON m.tenant_id=t.id
		WHERE t.id=$1 AND m.user_id=$2 AND t.status='active' AND m.status='active' AND m.deleted_at IS NULL`,
		principal.TenantID, principal.UserID).Scan(new(int))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return domain.Principal{}, err
	}
	return principal, nil
}

func (p *Postgres) RecordLogin(ctx context.Context, principal domain.Principal) error {
	return insertAudit(ctx, p.DB, principal.TenantID, principal.UserID, "auth.login", "user", principal.UserID, map[string]string{})
}

func (p *Postgres) ListUsers(ctx context.Context, tenantID, filter string, limit, offset int) (domain.UserPage, error) {
	filter = strings.ToLower(filter) + "%"
	var page domain.UserPage
	page.Limit, page.Offset = limit, offset
	if err := p.DB.QueryRowContext(ctx, `SELECT count(*) FROM memberships m JOIN users u ON u.id=m.user_id
		WHERE m.tenant_id=$1 AND m.deleted_at IS NULL AND (lower(u.email) LIKE $2 OR lower(m.display_name) LIKE $2)`,
		tenantID, filter).Scan(&page.Total); err != nil {
		return page, err
	}
	rows, err := p.DB.QueryContext(ctx, `SELECT u.id::text,u.email,m.display_name,m.status,m.created_at
		FROM memberships m JOIN users u ON u.id=m.user_id
		WHERE m.tenant_id=$1 AND m.deleted_at IS NULL AND (lower(u.email) LIKE $2 OR lower(m.display_name) LIKE $2)
		ORDER BY m.created_at DESC,u.id LIMIT $3 OFFSET $4`, tenantID, filter, limit, offset)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	page.Items = []domain.User{}
	for rows.Next() {
		var user domain.User
		if err = rows.Scan(&user.ID, &user.Email, &user.DisplayName, &user.Status, &user.CreatedAt); err != nil {
			return page, err
		}
		page.Items = append(page.Items, user)
	}
	return page, rows.Err()
}

func (p *Postgres) CreateUser(ctx context.Context, principal domain.Principal, email, passwordHash, displayName string) (domain.User, error) {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, err
	}
	defer tx.Rollback()
	userID, err := newID()
	if err != nil {
		return domain.User{}, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO users(id,email,password_hash,name)
		VALUES($1,lower($2),$3,$4) ON CONFLICT(email) DO UPDATE SET email=EXCLUDED.email
		RETURNING id::text`, userID, email, passwordHash, displayName).Scan(&userID)
	if err != nil {
		return domain.User{}, err
	}
	var user domain.User
	err = tx.QueryRowContext(ctx, `INSERT INTO memberships(tenant_id,user_id,display_name)
		VALUES($1,$2,$3) RETURNING user_id::text,$3,status,created_at`,
		principal.TenantID, userID, displayName).Scan(&user.ID, &user.DisplayName, &user.Status, &user.CreatedAt)
	if err != nil {
		return domain.User{}, mapDBError(err)
	}
	err = tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id=$1`, userID).Scan(&user.Email)
	if err != nil {
		return domain.User{}, err
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "user.created", "user", user.ID, map[string]string{}); err != nil {
		return domain.User{}, err
	}
	return user, tx.Commit()
}

func (p *Postgres) UpdateUser(ctx context.Context, principal domain.Principal, id, displayName, status string) (domain.User, error) {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, err
	}
	defer tx.Rollback()
	var user domain.User
	err = tx.QueryRowContext(ctx, `UPDATE memberships SET display_name=COALESCE(NULLIF($3,''),display_name),
		status=COALESCE(NULLIF($4,''),status)
		WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL
		RETURNING user_id::text,display_name,status,created_at`, principal.TenantID, id, displayName, status).
		Scan(&user.ID, &user.DisplayName, &user.Status, &user.CreatedAt)
	if err != nil {
		return user, mapDBError(err)
	}
	if err = tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id=$1`, id).Scan(&user.Email); err != nil {
		return user, err
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "user.updated", "user", id,
		map[string]string{"display_name": displayName, "status": status}); err != nil {
		return user, err
	}
	return user, tx.Commit()
}

func (p *Postgres) DeleteUser(ctx context.Context, principal domain.Principal, id string) error {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE memberships SET deleted_at=now()
		WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL`, principal.TenantID, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "user.deleted", "user", id, map[string]string{}); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT id::text,name,description,created_at FROM roles
		WHERE tenant_id=$1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := []domain.Role{}
	for rows.Next() {
		var role domain.Role
		if err := rows.Scan(&role.ID, &role.Name, &role.Description, &role.CreatedAt); err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	return roles, rows.Err()
}

func (p *Postgres) CreateRole(ctx context.Context, principal domain.Principal, name, description string) (domain.Role, error) {
	var role domain.Role
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return role, err
	}
	defer tx.Rollback()
	roleID, err := newID()
	if err != nil {
		return role, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO roles(id,tenant_id,name,description)
		VALUES($1,$2,$3,$4) RETURNING id::text,name,description,created_at`,
		roleID, principal.TenantID, name, description).
		Scan(&role.ID, &role.Name, &role.Description, &role.CreatedAt)
	if err != nil {
		return role, mapDBError(err)
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "role.created", "role", role.ID,
		map[string]string{"name": name}); err != nil {
		return role, err
	}
	return role, tx.Commit()
}

func (p *Postgres) AssignRole(ctx context.Context, principal domain.Principal, userID, roleID string) error {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var memberExists, roleExists bool
	err = tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM memberships WHERE tenant_id=$1 AND user_id=$2 AND deleted_at IS NULL),
		EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$3)`,
		principal.TenantID, userID, roleID).Scan(&memberExists, &roleExists)
	if err != nil {
		return err
	}
	if !memberExists || !roleExists {
		return ErrNotFound
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO membership_roles(tenant_id,user_id,role_id)
		VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, principal.TenantID, userID, roleID)
	if err != nil {
		return err
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "role.assigned", "user", userID, map[string]string{"role_id": roleID}); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) ListPermissions(ctx context.Context) ([]domain.Permission, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT resource,action FROM permissions ORDER BY resource,action`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []domain.Permission{}
	for rows.Next() {
		var permission domain.Permission
		if err := rows.Scan(&permission.Resource, &permission.Action); err != nil {
			return nil, err
		}
		result = append(result, permission)
	}
	return result, rows.Err()
}

func (p *Postgres) GrantPermission(ctx context.Context, principal domain.Principal, roleID string, permission domain.Permission) error {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT rp.id FROM permissions rp WHERE rp.resource=$1 AND rp.action=$2`,
		permission.Resource, permission.Action).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id)
		SELECT $1,$2,$3 WHERE EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2)
		ON CONFLICT DO NOTHING`, principal.TenantID, roleID, id)
	if err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2)`,
		principal.TenantID, roleID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "permission.granted", "role", roleID,
		map[string]string{"permission": permission.Resource + ":" + permission.Action}); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) RevokePermission(ctx context.Context, principal domain.Principal, roleID string, permission domain.Permission) error {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `DELETE FROM role_permissions rp
		USING permissions p
		WHERE rp.tenant_id=$1 AND rp.role_id=$2 AND rp.permission_id=p.id
		AND p.resource=$3 AND p.action=$4`, principal.TenantID, roleID, permission.Resource, permission.Action)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		var roleExists, permissionExists bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2),
			EXISTS(SELECT 1 FROM permissions WHERE resource=$3 AND action=$4)`,
			principal.TenantID, roleID, permission.Resource, permission.Action).Scan(&roleExists, &permissionExists); err != nil {
			return err
		}
		if !roleExists || !permissionExists {
			return ErrNotFound
		}
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "permission.revoked", "role", roleID,
		map[string]string{"permission": permission.Resource + ":" + permission.Action}); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) UnassignRole(ctx context.Context, principal domain.Principal, userID, roleID string) error {
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `DELETE FROM membership_roles
		WHERE tenant_id=$1 AND user_id=$2 AND role_id=$3`, principal.TenantID, userID, roleID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err = insertAudit(ctx, tx, principal.TenantID, principal.UserID, "role.unassigned", "user", userID,
		map[string]string{"role_id": roleID}); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) HasPermission(ctx context.Context, principal domain.Principal, permission domain.Permission) (bool, error) {
	var allowed bool
	err := p.DB.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM membership_roles mr
		JOIN role_permissions rp ON rp.tenant_id=mr.tenant_id AND rp.role_id=mr.role_id
		JOIN permissions p ON p.id=rp.permission_id
		JOIN memberships m ON m.tenant_id=mr.tenant_id AND m.user_id=mr.user_id
		JOIN tenants t ON t.id=m.tenant_id
		WHERE mr.tenant_id=$1 AND mr.user_id=$2 AND p.resource=$3 AND p.action=$4
		AND m.deleted_at IS NULL AND m.status='active' AND t.status='active')`,
		principal.TenantID, principal.UserID, permission.Resource, permission.Action).Scan(&allowed)
	return allowed, err
}

func (p *Postgres) IsActive(ctx context.Context, principal domain.Principal) (bool, error) {
	var active bool
	err := p.DB.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM memberships m JOIN tenants t ON t.id=m.tenant_id
		WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.deleted_at IS NULL
		AND m.status='active' AND t.status='active')`, principal.TenantID, principal.UserID).Scan(&active)
	return active, err
}

func (p *Postgres) AuditLogs(ctx context.Context, tenantID string, limit int) ([]map[string]any, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT actor_id::text,action,target_type,target_id,details,created_at
		FROM audit_logs WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []map[string]any{}
	for rows.Next() {
		var actor sql.NullString
		var action, targetType, targetID string
		var details []byte
		var at time.Time
		if err := rows.Scan(&actor, &action, &targetType, &targetID, &details, &at); err != nil {
			return nil, err
		}
		var decoded any
		if err = json.Unmarshal(details, &decoded); err != nil {
			return nil, err
		}
		result = append(result, map[string]any{"actor_id": nullableString(actor), "action": action, "target_type": targetType,
			"target_id": targetID, "details": decoded, "created_at": at})
	}
	return result, rows.Err()
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertAudit(ctx context.Context, exec executor, tenantID, actorID, action, targetType, targetID string, details any) error {
	data, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = exec.ExecContext(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,details)
		VALUES($1,NULLIF($2,'')::uuid,$3,$4,$5,$6)`, tenantID, actorID, action, targetType, targetID, data)
	return err
}

func nullableString(value sql.NullString) any {
	if !value.Valid {
		return nil
	}
	return value.String
}

func mapDBError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrConflict
	}
	return err
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate UUID: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
