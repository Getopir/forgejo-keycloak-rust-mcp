// SPDX-FileCopyrightText: 2026 GetOPIR contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package repo

import (
    "net/http"
    "testing"

    actions_model "forgejo.org/models/actions"
    "forgejo.org/models/db"
    repo_model "forgejo.org/models/repo"
    "forgejo.org/models/unittest"
    user_model "forgejo.org/models/user"
    "forgejo.org/modules/optional"
    "forgejo.org/services/auth"
    "forgejo.org/services/contexttest"

    "github.com/stretchr/testify/require"
)

type attachmentTaskAuthentication struct {
    *auth.BaseAuthenticationResult
    taskID int64
}

func (a *attachmentTaskAuthentication) User() *user_model.User { return user_model.NewActionsUser() }
func (a *attachmentTaskAuthentication) ActionsTaskID() optional.Option[int64] { return optional.Some(a.taskID) }

func TestActionsReleaseAttachment(t *testing.T) {
    for _, tc := range []struct {
        name string
        taskRepoID int64
        fork, draft, anonymous, missingTask, completed bool
        status int
    }{
        {name: "same private repository", taskRepoID: 1, status: http.StatusSeeOther},
        {name: "other repository", taskRepoID: 4, status: http.StatusNotFound},
        {name: "fork reads published release", taskRepoID: 1, fork: true, status: http.StatusSeeOther},
        {name: "fork cannot read draft", taskRepoID: 1, fork: true, draft: true, status: http.StatusNotFound},
        {name: "nonfork reads draft", taskRepoID: 1, draft: true, status: http.StatusSeeOther},
        {name: "anonymous cannot read private release", taskRepoID: 1, anonymous: true, status: http.StatusNotFound},
        {name: "completed task cannot reuse authenticated context", taskRepoID: 1, completed: true, status: http.StatusNotFound},
        {name: "missing task fails closed", taskRepoID: 1, missingTask: true, status: http.StatusInternalServerError},
    } {
        t.Run(tc.name, func(t *testing.T) {
            unittest.PrepareTestEnv(t)
            ctx, response := contexttest.MockContext(t, "/attachments/91800000-0000-4000-8000-000000000001")
            repository := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
            repository.IsPrivate = true
            _, err := db.GetEngine(ctx).ID(repository.ID).Cols("is_private").Update(repository)
            require.NoError(t, err)
            task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: 47})
            task.RepoID, task.IsForkPullRequest = tc.taskRepoID, tc.fork
            if tc.completed { task.Status = actions_model.StatusSuccess }
            _, err = db.GetEngine(ctx).ID(task.ID).Cols("repo_id", "is_fork_pull_request", "status").Update(task)
            require.NoError(t, err)
            release := &repo_model.Release{RepoID: repository.ID, TagName: "attachment-test", IsDraft: tc.draft}
            require.NoError(t, db.Insert(ctx, release))
            attach := &repo_model.Attachment{UUID: "91800000-0000-4000-8000-000000000001", RepoID: repository.ID, ReleaseID: release.ID, ExternalURL: "https://artifact.example/verified-archive"}
            require.NoError(t, db.Insert(ctx, attach))
            if tc.anonymous {
                ctx.Authentication = &auth.UnauthenticatedResult{BaseAuthenticationResult: &auth.BaseAuthenticationResult{}}
            } else {
                taskID := task.ID
                if tc.missingTask { taskID = 99999999 }
                ctx.Authentication = &attachmentTaskAuthentication{BaseAuthenticationResult: &auth.BaseAuthenticationResult{}, taskID: taskID}
                ctx.Doer = user_model.NewActionsUser()
                ctx.IsSigned = true
            }
            ServeAttachment(ctx, attach.UUID)
            require.Equal(t, tc.status, response.Code)
            if tc.status == http.StatusSeeOther { require.Equal(t, attach.ExternalURL, response.Header().Get("Location")) }
        })
    }
}
