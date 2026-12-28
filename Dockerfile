FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie AS build
WORKDIR /src
ARG TARGETOS
ARG TARGETARCH
COPY go.mod ./
COPY cmd ./cmd
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/syn ./cmd/syn

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/syn /syn
USER 65532:65532
ENTRYPOINT ["/syn"]
CMD ["serve"]
