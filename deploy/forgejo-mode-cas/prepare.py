#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 GetOPIR contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare reviewed Forgejo source for an atomic, mode-preserving patch API."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile


def replace_once(source: str, before: str, after: str) -> str:
    """Replace exactly one reviewed source fragment, rejecting changed inputs."""
    if source.count(before) != 1:
        raise ValueError("reviewed Forgejo source fragment is absent or ambiguous")
    return source.replace(before, after)


def patch_sources(root: Path, lock: dict) -> dict[str, str]:
    """Validate all upstream inputs before changing any source file."""
    sources = {}
    for name, expected in lock["files"].items():
        data = (root / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"unreviewed Forgejo source: {name}")
        sources[name] = data.decode("utf-8")

    name = "routers/api/v1/utils/page.go"
    sources[name] = replace_once(sources[name],
        "\treturn db.ListOptions{\n\t\tPage:     ctx.FormInt(\"page\"),\n\t\tPageSize: convert.ToCorrectPageSize(ctx.FormInt(\"limit\")),\n\t}\n",
        "\tlistOptions := db.ListOptions{\n\t\tPage:     ctx.FormInt(\"page\"),\n\t\tPageSize: convert.ToCorrectPageSize(ctx.FormInt(\"limit\")),\n\t}\n\tlistOptions.SetDefaultValues()\n\treturn listOptions\n")

    name = "models/db/list.go"
    sources[name] = replace_once(sources[name],
        "\tpage, pageSize := opts.GetPage(), opts.GetPageSize()\n\tif !opts.IsListAll() && pageSize > 0 && page >= 1 {\n\t\tsess.Limit(pageSize, (page-1)*pageSize)\n\t}\n",
        "\tpage, pageSize := opts.GetPage(), opts.GetPageSize()\n\tif page < 1 {\n\t\tpage = 1\n\t}\n\tif !opts.IsListAll() && pageSize > 0 {\n\t\tsess.Limit(pageSize, (page-1)*pageSize)\n\t}\n")

    name = "routers/api/v1/repo/patch.go"
    sources[name] = replace_once(sources[name], 'import (\n', 'import (\n\t"encoding/hex"\n')
    sources[name] += '''
// ApplyDiffPatchCAS requires a complete expected commit on the CAS-only route.
func ApplyDiffPatchCAS(ctx *context.APIContext) {
    input := web.GetForm(ctx).(*api.ApplyDiffPatchFileOptions)
    _, err := hex.DecodeString(input.SHA)
    if (len(input.SHA) != 40 && len(input.SHA) != 64) || err != nil {
        ctx.Error(http.StatusUnprocessableEntity, "Invalid", "a complete expected commit is required")
        return
    }
    ApplyDiffPatch(ctx)
}
'''
    sources[name] = replace_once(sources[name], "\t\tSHA:       apiOpts.SHA,", "\t\tSHA:       apiOpts.SHA,\n\t\tLastCommitID: apiOpts.SHA,")
    sources[name] = replace_once(sources[name], "models.IsErrSHADoesNotMatch(err) ||", "models.IsErrSHADoesNotMatch(err) || models.IsErrCommitIDDoesNotMatch(err) ||")
    sources[name] = replace_once(sources[name],
        "\tif err != nil {\n\t\tif models.IsErrUserCannotCommit(err)",
        '\tif err != nil {\n\t\tif git.IsErrPushOutOfDate(err) {\n\t\t\tctx.Error(http.StatusConflict, "Conflict", err)\n\t\t\treturn\n\t\t}\n\t\tif models.IsErrUserCannotCommit(err)')

    name = "routers/api/v1/api.go"
    route = next(line for line in sources[name].splitlines() if 'm.Post("/diffpatch",' in line)
    sources[name] = replace_once(sources[name], route, route + "\n" + route.replace('"/diffpatch"', '"/diffpatch-cas"').replace("repo.ApplyDiffPatch)", "repo.ApplyDiffPatchCAS)"))

    name = "routers/api/v1/misc/version.go"
    sources[name] = replace_once(sources[name], "\tctx.JSON(http.StatusOK,", '\tctx.Resp.Header().Set("X-Forgejo-Diffpatch-CAS", "commit-sha-v1")\n\tctx.JSON(http.StatusOK,')

    name = "services/repository/files/patch.go"
    sources[name] = replace_once(sources[name], "CurrentCommitID: opts.LastCommitID,", "CurrentCommitID: commit.ID.String(),")
    sources[name] = replace_once(sources[name],
        "\tif err := t.Push(doer, commitHash, opts.NewBranch, false); err != nil {",
        "\texpectedTarget := opts.LastCommitID\n\tif opts.NewBranch != opts.OldBranch {\n\t\texpectedTarget = \"\"\n\t}\n\tif err := t.PushWithLease(doer, commitHash, opts.NewBranch, expectedTarget); err != nil {")

    name = "services/repository/files/temp_repo.go"
    sources[name] = replace_once(sources[name],
        "func (t *TemporaryUploadRepository) Push(doer *user_model.User, commitHash, branch string, force bool) error {",
        "func (t *TemporaryUploadRepository) Push(doer *user_model.User, commitHash, branch string, force bool) error {\n\treturn t.push(doer, commitHash, branch, force, nil)\n}\n\n// PushWithLease commits only while the destination still names expectedCommit.\n// An empty expectedCommit requires the destination branch to remain absent.\nfunc (t *TemporaryUploadRepository) PushWithLease(doer *user_model.User, commitHash, branch, expectedCommit string) error {\n\treturn t.push(doer, commitHash, branch, false, &expectedCommit)\n}\n\nfunc (t *TemporaryUploadRepository) push(doer *user_model.User, commitHash, branch string, force bool, expectedCommit *string) error {")
    sources[name] = replace_once(sources[name], "\t\tForce:  force,", "\t\tForce:  force,\n\t\tExpectedRemoteCommit: expectedCommit,")

    name = "modules/git/repo.go"
    sources[name] = replace_once(sources[name], "\tForce                bool", "\tForce                bool\n\tExpectedRemoteCommit *string")
    sources[name] = replace_once(sources[name], '\tcmd.AddArguments("push")',
        '\tcmd.AddArguments("push")\n\texpectedDestination := ""\n\tif opts.ExpectedRemoteCommit != nil {\n\t\t_, destination, ok := strings.Cut(opts.Branch, ":")\n\t\tif !ok || !strings.HasPrefix(destination, BranchPrefix) || opts.Force || opts.Mirror {\n\t\t\treturn fmt.Errorf("expected remote commit requires one explicit branch without force or mirror")\n\t\t}\n\t\texpectedDestination = destination\n\t\tcmd.AddOptionFormat("--force-with-lease=%s:%s", destination, *opts.ExpectedRemoteCommit)\n\t}')
    sources[name] = replace_once(sources[name], 'if strings.Contains(stderr, "non-fast-forward") {',
        'leaseRefRace := opts.ExpectedRemoteCommit != nil && strings.Contains(stderr, "cannot lock ref \'"+expectedDestination+"\':") && (strings.Contains(stderr, "but expected") || strings.Contains(stderr, "reference already exists"))\n\t\tif strings.Contains(stderr, "non-fast-forward") || strings.Contains(stderr, "stale info") || leaseRefRace {')

    name = "services/repository/files/tree.go"
    sources[name] = replace_once(sources[name], "tree.SHA = gitTree.ResolvedID.String()", "tree.SHA = gitTree.ID.String()")

    name = "modules/git/commit.go"
    sources[name] = replace_once(sources[name], "\t\tcase 'M':", "\t\tcase 'M', 'T':")

    name = "routers/web/repo/attachment.go"
    sources[name] = replace_once(sources[name], '\t"forgejo.org/models/auth"', '\tactions_model "forgejo.org/models/actions"\n\t"forgejo.org/models/auth"')
    sources[name] = replace_once(sources[name], '\t"forgejo.org/models/unit"', '\t"forgejo.org/models/unit"\n\tuser_model "forgejo.org/models/user"')
    sources[name] = replace_once(sources[name], '\t\tif reducer != nil {', '''\t\tif ctx.Doer != nil && ctx.Doer.ID == user_model.ActionsUserID && ctx.Authentication.ActionsTaskID().Has() {
            _, taskID := ctx.Authentication.ActionsTaskID().Get()
            task, taskErr := actions_model.GetTaskByID(ctx, taskID)
            if taskErr != nil {
                ctx.ServerError("GetTaskByID", taskErr)
                return
            }
            // A job token is confined to the repository that owns the task.
            if task.RepoID != repository.ID || task.Status != actions_model.StatusRunning {
                ctx.Error(http.StatusNotFound)
                return
            }
            perm, err = access_model.GetActionRepoPermission(ctx, repository, task)
        } else if reducer != nil {''')

    name = "models/actions/artifact.go"
    sources[name] = replace_once(sources[name],
        "// ListPendingDeleteArtifacts returns all artifacts in pending-delete status.\n"
        "// limit is the max number of artifacts to return.\n"
        "func ListPendingDeleteArtifacts(ctx context.Context, limit int) ([]*ActionArtifact, error) {\n"
        "\tarts := make([]*ActionArtifact, 0, limit)\n"
        "\treturn arts, db.GetEngine(ctx).\n"
        "\t\tWhere(\"status = ?\", ArtifactStatusPendingDeletion).Limit(limit).Find(&arts)\n"
        "}\n",
        "// ListPendingDeleteArtifacts returns the artifacts the cleanup job may remove.\n"
        "// An artifact is eligible once its retention has ended, when a user requested\n"
        "// its deletion, or when an earlier cleanup already marked it deleted. limit is\n"
        "// the max number of artifacts to return.\n"
        "func ListPendingDeleteArtifacts(ctx context.Context, limit int) ([]*ActionArtifact, error) {\n"
        "\tarts := make([]*ActionArtifact, 0, limit)\n"
        "\treturn arts, db.GetEngine(ctx).\n"
        "\t\tWhere(builder.Or(\n"
        "\t\t\tbuilder.Lte{\"expired_unix\": timeutil.TimeStamp(time.Now().Unix())},\n"
        "\t\t\tbuilder.In(\"status\", ArtifactStatusPendingDeletion, ArtifactStatusDeleted),\n"
        "\t\t)).\n"
        "\t\tLimit(limit).Find(&arts)\n"
        "}\n")
    sources[name] = replace_once(sources[name],
        "// SetArtifactDeleted sets an artifact to deleted\n"
        "func SetArtifactDeleted(ctx context.Context, artifactID int64) error {\n"
        "\t_, err := db.GetEngine(ctx).ID(artifactID).Cols(\"status\").Update(&ActionArtifact{Status: int64(ArtifactStatusDeleted)})\n"
        "\treturn err\n"
        "}\n",
        "// SetArtifactDeleted sets an artifact to deleted\n"
        "func SetArtifactDeleted(ctx context.Context, artifactID int64) error {\n"
        "\t_, err := db.GetEngine(ctx).ID(artifactID).Cols(\"status\").Update(&ActionArtifact{Status: int64(ArtifactStatusDeleted)})\n"
        "\treturn err\n"
        "}\n"
        "\n"
        "// DeleteArtifact removes an artifact record once its storage object is gone.\n"
        "func DeleteArtifact(ctx context.Context, artifactID int64) error {\n"
        "\t_, err := db.DeleteByID[ActionArtifact](ctx, artifactID)\n"
        "\treturn err\n"
        "}\n")

    name = "services/actions/cleanup.go"
    sources[name] = replace_once(sources[name],
        "\t\tfor _, artifact := range artifacts {\n"
        "\t\t\tif err := actions_model.SetArtifactDeleted(taskCtx, artifact.ID); err != nil {\n"
        "\t\t\t\tlog.Error(\"Cannot set artifact %d deleted: %v\", artifact.ID, err)\n"
        "\t\t\t\tcontinue\n"
        "\t\t\t}\n"
        "\t\t\tif err := storage.ActionsArtifacts.Delete(artifact.StoragePath); err != nil {\n"
        "\t\t\t\tlog.Error(\"Cannot delete artifact %d: %v\", artifact.ID, err)\n"
        "\t\t\t\tcontinue\n"
        "\t\t\t}\n"
        "\t\t\tlog.Info(\"Artifact %d set deleted\", artifact.ID)\n"
        "\t\t}\n"
        "\t\tif len(artifacts) < deleteArtifactBatchSize {\n"
        "\t\t\tlog.Debug(\"No more artifacts pending deletion\")\n"
        "\t\t\tbreak\n"
        "\t\t}\n",
        "\t\tdeleted := 0\n"
        "\t\tfor _, artifact := range artifacts {\n"
        "\t\t\tif err := storage.ActionsArtifacts.Delete(artifact.StoragePath); err != nil {\n"
        "\t\t\t\tlog.Error(\"Cannot delete artifact %d: %v\", artifact.ID, err)\n"
        "\t\t\t\tcontinue\n"
        "\t\t\t}\n"
        "\t\t\tif err := actions_model.DeleteArtifact(taskCtx, artifact.ID); err != nil {\n"
        "\t\t\t\tlog.Error(\"Cannot delete artifact %d record: %v\", artifact.ID, err)\n"
        "\t\t\t\tcontinue\n"
        "\t\t\t}\n"
        "\t\t\tdeleted++\n"
        "\t\t\tlog.Info(\"Artifact %d deleted\", artifact.ID)\n"
        "\t\t}\n"
        "\t\tif deleted == 0 && len(artifacts) > 0 {\n"
        "\t\t\tlog.Error(\"No artifact could be deleted in this batch; retrying on the next run\")\n"
        "\t\t\tbreak\n"
        "\t\t}\n"
        "\t\tif len(artifacts) < deleteArtifactBatchSize {\n"
        "\t\t\tlog.Debug(\"No more artifacts pending deletion\")\n"
        "\t\t\tbreak\n"
        "\t\t}\n")

    for name, source in sources.items():
        (root / name).write_text(source, encoding="utf-8", newline="\n")
    return {name: hashlib.sha256(source.encode()).hexdigest() for name, source in sources.items()}


def prepare(archive: Path, destination: Path, lock: dict) -> dict:
    """Extract one hash-pinned source archive into a new private directory."""
    if hashlib.sha256(archive.read_bytes()).hexdigest() != lock["sha256"]:
        raise ValueError("Forgejo source archive does not match the reviewed digest")
    destination.mkdir(parents=True, exist_ok=False)
    with tarfile.open(archive) as source:
        source.extractall(destination, filter="data")
    root = destination / "forgejo"
    files = patch_sources(root, lock)
    for name in ["mode_publication_lease_test.go", "mode_publication_receive_race_test.go"]:
        test = root / "modules/git" / name
        if test.exists():
            raise ValueError("upstream already owns the adapter regression test path")
        shutil.copyfile(Path(__file__).with_name(name), test)
    test = root / "routers/web/repo/actions_attachment_test.go"
    if test.exists():
        raise ValueError("upstream already owns the attachment regression test path")
    shutil.copyfile(Path(__file__).with_name("actions_attachment_test.go"), test)
    test = root / "tests/integration/actions_attachment_test.go"
    if test.exists():
        raise ValueError("upstream already owns the attachment HTTP regression test path")
    shutil.copyfile(Path(__file__).with_name("actions_attachment_http_test.go"), test)
    test = root / "routers/api/v1/repo/actions_pagination_test.go"
    if test.exists():
        raise ValueError("upstream already owns the actions pagination regression test path")
    shutil.copyfile(Path(__file__).with_name("actions_pagination_test.go"), test)
    test = root / "models/db/find_and_count_page_test.go"
    if test.exists():
        raise ValueError("upstream already owns the FindAndCount page regression test path")
    shutil.copyfile(Path(__file__).with_name("find_and_count_page_test.go"), test)
    test = root / "services/actions/cleanup_artifact_retention_test.go"
    if test.exists():
        raise ValueError("upstream already owns the artifact retention regression test path")
    shutil.copyfile(Path(__file__).with_name("cleanup_artifact_retention_test.go"), test)
    return {"version": lock["version"], "archiveSha256": lock["sha256"], "files": files}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    lock = json.loads(Path(__file__).with_name("source.lock.json").read_text())
    print(json.dumps(prepare(args.archive, args.destination, lock), sort_keys=True))
