# syntax=docker/dockerfile:1

FROM golang:1.27.5-trixie AS build
WORKDIR /src
COPY go.mod ./
COPY VERSION ./VERSION
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=v$(cat VERSION)" -o /out/syn ./cmd/syn

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/syn /syn
# Kubernetes can only verify runAsNonRoot against a numeric user.
USER 65532:65532
ENTRYPOINT ["/syn"]
CMD ["serve"]
