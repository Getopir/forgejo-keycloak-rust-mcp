# SPDX-FileCopyrightText: 2026 GetOPIR contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
FROM data.forgejo.org/oci/golang@sha256:f496f8c537ed506626ee1a6913afb32c45068a48697163c088f604cc775a0c38 AS build
RUN apk --no-cache add build-base git nodejs npm python3
COPY source.lock.json prepare.py mode_publication_lease_test.go mode_publication_receive_race_test.go /adapter/
COPY forgejo-v17.0.1.tar.gz /adapter/
RUN python3 /adapter/prepare.py --archive /adapter/forgejo-v17.0.1.tar.gz --destination /source
WORKDIR /source/forgejo
ENV TAGS="bindata timetzdata sqlite sqlite_unlock_notify" CGO_ENABLED=1 GOTOOLCHAIN=auto
ENV FORGEJO_VERSION=17.0.1+punchcas1.gitea-1.22.0 FORGEJO_VERSION_API=17.0.1+punchcas1.gitea-1.22.0
RUN gofmt -w modules/git/repo.go modules/git/commit.go modules/git/mode_publication_lease_test.go modules/git/mode_publication_receive_race_test.go routers/api/v1/api.go routers/api/v1/repo/patch.go routers/api/v1/misc/version.go services/repository/files/patch.go services/repository/files/temp_repo.go services/repository/files/tree.go
RUN make frontend
RUN make go-check generate-backend
RUN apk --no-cache add bash
RUN go test -tags "$TAGS" ./modules/git -run '^TestModePublicationExpectedRef' -count=1
RUN LDFLAGS="-buildid=" make RELEASE_VERSION=17.0.1+punchcas1.gitea-1.22.0 GOFLAGS="-trimpath" static-executable

FROM forgejo-runtime
LABEL org.getopir.forgejo.diffpatch-cas="commit-sha-v1" org.getopir.forgejo.upstream="17.0.1"
COPY --from=build /source/forgejo/gitea /app/gitea/gitea
