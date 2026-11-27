// SPDX-FileCopyrightText: 2026 GetOPIR contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package actions

import (
	"fmt"
	"testing"
	"time"

	actions_model "forgejo.org/models/actions"
	"forgejo.org/models/db"
	"forgejo.org/models/unittest"
	"forgejo.org/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func removeAllArtifacts(t *testing.T) {
	t.Helper()
	_, err := db.GetEngine(db.DefaultContext).Where("1 = 1").NoAutoCondition().Delete(&actions_model.ActionArtifact{})
	require.NoError(t, err)
}

func insertArtifact(t *testing.T, id int64, status actions_model.ArtifactStatus, expired time.Time, name string) *actions_model.ActionArtifact {
	t.Helper()
	artifact := &actions_model.ActionArtifact{
		ID:           id,
		RunID:        id,
		RepoID:       4,
		OwnerID:      1,
		CommitSHA:    "c2d72f548424103f01ee1dc02889c1e2bff816b0",
		StoragePath:  fmt.Sprintf("4/%d/%d.chunk", id, id),
		ArtifactPath: name + ".txt",
		ArtifactName: name,
		Status:       int64(status),
		ExpiredUnix:  timeutil.TimeStamp(expired.Unix()),
	}
	unittest.AssertSuccessfulInsert(t, artifact)
	return artifact
}

func TestCleanupArtifactRetention(t *testing.T) {
	t.Run("A cleanup run removes expired and deletion-requested records", func(t *testing.T) {
		require.NoError(t, unittest.PrepareTestDatabase())
		removeAllArtifacts(t)

		now := time.Now()
		expired := insertArtifact(t, 9001, actions_model.ArtifactStatusUploadConfirmed, now.Add(-time.Hour), "expired")
		retained := insertArtifact(t, 9002, actions_model.ArtifactStatusUploadConfirmed, now.Add(time.Hour), "retained")
		pending := insertArtifact(t, 9003, actions_model.ArtifactStatusPendingDeletion, now.Add(time.Hour), "pending")
		previous := insertArtifact(t, 9004, actions_model.ArtifactStatusDeleted, now.Add(-time.Hour), "previous")

		require.NoError(t, CleanupArtifacts(db.DefaultContext))

		count, err := db.GetEngine(db.DefaultContext).Table("action_artifact").
			Where("expired_unix <= ?", timeutil.TimeStamp(now.Unix())).Count()
		require.NoError(t, err)
		assert.Zero(t, count, "a cleanup run must leave no artifact whose retention has ended")

		unittest.AssertNotExistsBean(t, &actions_model.ActionArtifact{ID: expired.ID})
		unittest.AssertNotExistsBean(t, &actions_model.ActionArtifact{ID: pending.ID})
		unittest.AssertNotExistsBean(t, &actions_model.ActionArtifact{ID: previous.ID})
		unittest.AssertExistsAndLoadBean(t, &actions_model.ActionArtifact{ID: retained.ID})
	})

	t.Run("The deletion selection covers every expired state", func(t *testing.T) {
		require.NoError(t, unittest.PrepareTestDatabase())
		removeAllArtifacts(t)

		now := time.Now()
		expired := insertArtifact(t, 9101, actions_model.ArtifactStatusExpired, now.Add(-time.Hour), "expired")
		pending := insertArtifact(t, 9102, actions_model.ArtifactStatusPendingDeletion, now.Add(time.Hour), "pending")
		deleted := insertArtifact(t, 9103, actions_model.ArtifactStatusDeleted, now.Add(time.Hour), "deleted")
		retained := insertArtifact(t, 9104, actions_model.ArtifactStatusUploadConfirmed, now.Add(time.Hour), "retained")

		artifacts, err := actions_model.ListPendingDeleteArtifacts(db.DefaultContext, 100)
		require.NoError(t, err)

		selected := make(map[int64]bool, len(artifacts))
		for _, artifact := range artifacts {
			selected[artifact.ID] = true
		}
		assert.True(t, selected[expired.ID], "an expired artifact must be selected")
		assert.True(t, selected[pending.ID], "a pending-deletion artifact must be selected")
		assert.True(t, selected[deleted.ID], "an already-deleted record must be selected")
		assert.False(t, selected[retained.ID], "an artifact within retention must be kept")
	})
}
