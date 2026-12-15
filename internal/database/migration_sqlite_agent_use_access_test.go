package database

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Migration 000059 adds custom_agents.use_access after the SQLite schema
// reached 000058 (session_secrets). Starting from 58 isolates this migration
// and pins its version so a later renumbering cannot silently collide.
func TestSQLiteAgentUseAccessUpgradePreservesExistingRows(t *testing.T) {
	root := sqliteRepoRoot(t)
	chdirAndRestore(t, copySQLiteMigrationsThrough(t, root, 58))
	path := filepath.Join(t.TempDir(), "policy.db")
	opts := MigrationOptions{SQLiteDBPath: path}
	require.NoError(t, RunMigrationsWithOptions("sqlite3://unused", opts))
	db := openSQLiteDB(t, path)
	_, err := db.Exec(`INSERT INTO custom_agents (id, name, tenant_id) VALUES ('existing', 'Existing', 7)`)
	require.NoError(t, err)

	chdirAndRestore(t, root)
	require.NoError(t, RunMigrationsWithOptions("sqlite3://unused", opts))
	version, dirty := sqliteMigrationState(t, db)
	require.Equal(t, 59, version)
	require.False(t, dirty)
	var policy sql.NullString
	var name string
	require.NoError(t,
		db.QueryRow("SELECT use_access, name FROM custom_agents WHERE id = 'existing'").Scan(&policy, &name))
	require.False(t, policy.Valid, "existing rows retain legacy access until configured")
	require.Equal(t, "Existing", name)
	const restricted = `{"mode":"restricted","user_ids":["selected-user"]}`
	_, err = db.Exec("UPDATE custom_agents SET use_access = ? WHERE id = 'existing'", restricted)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow("SELECT use_access FROM custom_agents WHERE id = 'existing'").Scan(&policy))
	require.Equal(t, restricted, policy.String)
}
