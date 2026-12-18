# ---------- Build stage ----------
FROM golang:1.22-alpine AS builder

RUN apk add --no-cache ca-certificates

WORKDIR /build
COPY go.mod ./
COPY main.go ./

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /webhook .

# ---------- Runtime stage ----------
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /webhook /webhook

USER 65534:65534
EXPOSE 8443

ENTRYPOINT ["/webhook"]
