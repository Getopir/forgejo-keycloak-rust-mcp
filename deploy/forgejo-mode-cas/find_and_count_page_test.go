// SPDX-FileCopyrightText: 2026 GetOPIR contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package db_test

import (
	"testing"

	"forgejo.org/models/db"
	repo_model "forgejo.org/models/repo"
	"forgejo.org/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// FindAndCount must normalize page < 1 exactly as Find does; otherwise a
// page-zero list skips the LIMIT and scans the whole table. See Punch#1083.
func TestFindAndCountNormalizesPage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())

	var total int
	has, err := db.GetEngine(db.DefaultContext).SQL("SELECT COUNT(*) FROM repo_unit").Get(&total)
	require.NoError(t, err)
	require.True(t, has)
	require.Greater(t, total, 2)

	opts := &db.ListOptions{Page: 0, PageSize: 2}
	rows, count, err := db.FindAndCount[repo_model.RepoUnit](db.DefaultContext, opts)
	require.NoError(t, err)
	assert.EqualValues(t, total, count)
	assert.Len(t, rows, 2)
}
