FROM golang:1.27.5-trixie AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/syn ./cmd/syn

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/syn /syn
USER nonroot:nonroot
ENTRYPOINT ["/syn"]
CMD ["serve"]
