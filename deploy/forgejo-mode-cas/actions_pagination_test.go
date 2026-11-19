// SPDX-FileCopyrightText: 2026 GetOPIR contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package repo

import (
	"net/http"
	"testing"

	actions_model "forgejo.org/models/actions"
	repo_model "forgejo.org/models/repo"
	"forgejo.org/models/unittest"
	"forgejo.org/modules/setting"
	api "forgejo.org/modules/structs"
	"forgejo.org/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A missing or non-positive page must still produce a bounded list. Before the
// page normalisation, a page of zero skipped the query limit entirely, so the
// handler scanned every action run or task and loaded each row's attributes.
func TestActionsListNormalizesPage(t *testing.T) {
	unittest.PrepareTestEnv(t)

	for _, page := range []string{"", "0", "-1"} {
		t.Run("runs page="+page, func(t *testing.T) {
			ctx, resp := contexttest.MockAPIContext(t, "user5/repo4/actions/runs")
			contexttest.LoadRepo(t, ctx, 4)
			ctx.SetFormString("limit", "1")
			if page != "" {
				ctx.SetFormString("page", page)
			}

			ListActionRuns(ctx)
			require.Equal(t, http.StatusOK, resp.Code)
			var runResp api.ListActionRunResponse
			contexttest.DecodeJSON(t, resp, &runResp)
			assert.Len(t, runResp.Entries, 1)
			assert.Equal(t, int64(6), runResp.TotalCount)
		})

		t.Run("tasks page="+page, func(t *testing.T) {
			ctx, resp := contexttest.MockAPIContext(t, "user5/repo4/actions/tasks")
			contexttest.LoadRepo(t, ctx, 4)
			ctx.SetFormString("limit", "1")
			if page != "" {
				ctx.SetFormString("page", page)
			}

			ListActionTasks(ctx)
			require.Equal(t, http.StatusOK, resp.Code)
			var taskResp api.ActionTaskResponse
			contexttest.DecodeJSON(t, resp, &taskResp)
			assert.Len(t, taskResp.Entries, 1)
			assert.Equal(t, int64(12), taskResp.TotalCount)
		})
	}
}

// An absent limit must fall back to the documented default page size instead of
// leaving the query unbounded.
func TestActionsListDefaultsLimit(t *testing.T) {
	unittest.PrepareTestEnv(t)

	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	added := setting.API.DefaultPagingNum + 5
	for i := range added {
		unittest.AssertSuccessfulInsert(t, &actions_model.ActionRun{
			Title:        "pagination regression",
			RepoID:       repo.ID,
			OwnerID:      repo.OwnerID,
			WorkflowID:   "pagination.yml",
			Index:        int64(1000 + i),
			Ref:          "refs/heads/main",
			CommitSHA:    "0123456789abcdef0123456789abcdef01234567",
			Event:        "push",
			TriggerEvent: "push",
			Status:       actions_model.StatusSuccess,
		})
	}

	ctx, resp := contexttest.MockAPIContext(t, "user5/repo4/actions/runs")
	contexttest.LoadRepo(t, ctx, 4)

	ListActionRuns(ctx)
	require.Equal(t, http.StatusOK, resp.Code)
	var runResp api.ListActionRunResponse
	contexttest.DecodeJSON(t, resp, &runResp)
	assert.Len(t, runResp.Entries, setting.API.DefaultPagingNum)
	assert.Equal(t, int64(6+added), runResp.TotalCount)
}
