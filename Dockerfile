# Base images are pinned by digest (multi-arch). The Go version, the digests
# and the `go` line in go.mod are frozen for the whole study.
#
# golang:1.27.4
FROM golang@sha256:5e8afd493a7124a8586e134d9b532731161d4b9becf9dee5a5956b107426f93d AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/hop ./cmd/hop

# gcr.io/distroless/static-debian12:nonroot
FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/hop /hop
EXPOSE 8080
ENTRYPOINT ["/hop"]
