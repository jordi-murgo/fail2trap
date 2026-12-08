FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' \
    -o /out/fail2trap ./cmd/fail2trap

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/fail2trap /fail2trap
USER nonroot:nonroot
# Listen on the loopback by default; fail2ban redirects there. No shell and no
# other binaries are present in this image.
EXPOSE 2222
ENTRYPOINT ["/fail2trap"]
