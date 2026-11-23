# SPDX-FileCopyrightText: 2026 GetOPIR contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
FROM data.forgejo.org/oci/golang@sha256:f496f8c537ed506626ee1a6913afb32c45068a48697163c088f604cc775a0c38 AS build
RUN apk --no-cache add build-base git git-lfs nodejs npm python3 bash
RUN addgroup -g 1000 forgejo-build && adduser -D -u 1000 -G forgejo-build forgejo-build && mkdir /build && chown forgejo-build:forgejo-build /build /go
ENV HOME=/home/forgejo-build USER=forgejo-build
USER forgejo-build
COPY source.lock.json prepare.py mode_publication_lease_test.go mode_publication_receive_race_test.go actions_attachment_test.go actions_attachment_http_test.go actions_pagination_test.go find_and_count_page_test.go cleanup_artifact_retention_test.go /adapter/
COPY forgejo-v17.0.1.tar.gz /adapter/
RUN python3 /adapter/prepare.py --archive /adapter/forgejo-v17.0.1.tar.gz --destination /build/source
WORKDIR /build/source/forgejo
ENV TAGS="bindata timetzdata sqlite sqlite_unlock_notify" CGO_ENABLED=1 GOTOOLCHAIN=auto
ENV FORGEJO_VERSION=17.0.1+punchcas2.gitea-1.22.0 FORGEJO_VERSION_API=17.0.1+punchcas2.gitea-1.22.0
RUN gofmt -w modules/git/repo.go modules/git/commit.go modules/git/mode_publication_lease_test.go modules/git/mode_publication_receive_race_test.go models/db/list.go models/db/find_and_count_page_test.go routers/api/v1/api.go routers/api/v1/repo/patch.go routers/api/v1/utils/page.go routers/api/v1/misc/version.go services/repository/files/patch.go services/repository/files/temp_repo.go services/repository/files/tree.go routers/web/repo/attachment.go routers/web/repo/actions_attachment_test.go routers/api/v1/repo/actions_pagination_test.go tests/integration/actions_attachment_test.go models/actions/artifact.go services/actions/cleanup.go services/actions/cleanup_artifact_retention_test.go
RUN make frontend
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 make go-check generate-backend
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 go test -tags "$TAGS" ./modules/git -run '^TestModePublicationExpectedRef' -count=1
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 go test -tags "$TAGS" ./routers/web/repo -run '^TestActionsReleaseAttachment' -count=1
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 go test -tags "$TAGS" ./models/db -run '^TestFindAndCountNormalizesPage$' -count=1
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 go test -tags "$TAGS" ./services/actions -run '^TestCleanupArtifactRetention$' -count=1
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 go test -tags "$TAGS" ./routers/api/v1/repo -run '^TestActionsList' -count=1
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 make 'test-sqlite#TestActionsReleaseAttachmentHTTP'
RUN --mount=type=cache,id=punch-forgejo-modules,target=/go/pkg/mod,uid=1000,gid=1000 --mount=type=cache,id=punch-forgejo-compile,target=/home/forgejo-build/.cache/go-build,uid=1000,gid=1000 LDFLAGS="-buildid=" make RELEASE_VERSION=17.0.1+punchcas2.gitea-1.22.0 GOFLAGS="-trimpath" static-executable

FROM forgejo-runtime
LABEL org.getopir.forgejo.diffpatch-cas="commit-sha-v1" org.getopir.forgejo.upstream="17.0.1" org.getopir.forgejo.actions-attachments="task-repo-v1"
COPY --from=build /build/source/forgejo/gitea /app/gitea/gitea
