package store

import (
	"context"
	"database/sql"
	"errors"
)

// SettingHumanOnly is the setting that makes every permission change
// human-only: see Store.HumanOnly.
const SettingHumanOnly = "permissions_human_only"

// HumanOnly reports whether every change to permissions (tool filters,
// access rules, the kind switch, namespace members, keys and identities,
// and the servers themselves) is reserved to a person in the admin UI. A
// value that cannot be read counts as on.
func (s *Store) HumanOnly(ctx context.Context) (bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", SettingHumanOnly).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	return v != "0", nil
}

// SetHumanOnly switches HumanOnly.
func (s *Store) SetHumanOnly(ctx context.Context, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
		SettingHumanOnly, v)
	return err
}
