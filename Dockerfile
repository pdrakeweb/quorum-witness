FROM golang:1.25-alpine AS build
WORKDIR /src
COPY observer/go.mod observer/go.sum ./
RUN go mod download
COPY observer/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /observer .

FROM alpine:3.22
RUN adduser -D -u 10001 witness
COPY --from=build /observer /usr/local/bin/observer
USER witness
ENTRYPOINT ["/usr/local/bin/observer"]
CMD ["run", "--config", "/config/observer.json"]
