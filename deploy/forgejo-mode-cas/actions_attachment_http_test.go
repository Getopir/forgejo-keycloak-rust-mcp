// SPDX-FileCopyrightText: 2026 GetOPIR contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package integration

import (
    "net/http"
    "strings"
    "testing"

    actions_model "forgejo.org/models/actions"
    "forgejo.org/models/db"
    repo_model "forgejo.org/models/repo"
    "forgejo.org/models/unittest"
    "forgejo.org/modules/storage"
    "forgejo.org/tests"

    "github.com/stretchr/testify/require"
)

func TestActionsReleaseAttachmentHTTP(t *testing.T) {
    for _, tc := range []struct {
        name string
        otherRepo, fork, draft, invalid, expired, finishAfterRead bool
        status int
    }{
        {name: "running own-repository token", status: http.StatusOK},
        {name: "cross-repository token", otherRepo: true, status: http.StatusNotFound},
        {name: "fork reads published bytes", fork: true, status: http.StatusOK},
        {name: "fork cannot read draft bytes", fork: true, draft: true, status: http.StatusNotFound},
        {name: "invalid token", invalid: true, status: http.StatusUnauthorized},
        {name: "completed task token", expired: true, status: http.StatusUnauthorized},
        {name: "reused token rejected on task completion", finishAfterRead: true, status: http.StatusOK},
    } {
        t.Run(tc.name, func(t *testing.T) {
            defer tests.PrepareTestEnv(t)()
            repository := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
            repository.IsPrivate = true
            _, err := db.GetEngine(t.Context()).ID(repository.ID).Cols("is_private").Update(repository)
            require.NoError(t, err)
            task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: 47})
            task.RepoID, task.OwnerID, task.IsForkPullRequest = repository.ID, repository.OwnerID, tc.fork
            task.Status = actions_model.StatusRunning
            if tc.otherRepo { task.RepoID = 4 }
            if tc.expired { task.Status = actions_model.StatusSuccess }
            task.GenerateToken()
            require.NoError(t, actions_model.UpdateTask(t.Context(), task, "repo_id", "owner_id", "is_fork_pull_request", "token", "token_salt", "token_hash", "token_last_eight", "status"))
            release := &repo_model.Release{RepoID: repository.ID, TagName: "http-attachment-test", IsDraft: tc.draft}
            require.NoError(t, db.Insert(t.Context(), release))
            attach := &repo_model.Attachment{UUID: "91800000-0000-4000-8000-000000000002", Name: "verified.tar.gz", RepoID: repository.ID, ReleaseID: release.ID}
            require.NoError(t, db.Insert(t.Context(), attach))
            const payload = "exact stored release archive bytes"
            _, err = storage.Attachments.Save(repo_model.AttachmentRelativePath(attach.UUID), strings.NewReader(payload), -1)
            require.NoError(t, err)
            token := task.Token
            if tc.invalid { token = "invalid-attachment-task-token" }
            req := NewRequest(t, "GET", "/attachments/"+attach.UUID).SetHeader("Authorization", "token "+token)
            response := MakeRequest(t, req, tc.status)
            if tc.status == http.StatusOK { require.Equal(t, payload, response.Body.String()) }
            if tc.finishAfterRead {
                task.Status = actions_model.StatusSuccess
                require.NoError(t, actions_model.UpdateTask(t.Context(), task, "status"))
                MakeRequest(t, NewRequest(t, "GET", "/attachments/"+attach.UUID).SetHeader("Authorization", "token "+token), http.StatusUnauthorized)
            }
        })
    }
}
