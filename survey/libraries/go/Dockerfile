FROM golang:1.27 AS build
WORKDIR /src
RUN go mod init survey && go get github.com/jackc/pgx/v5@latest github.com/lib/pq@latest github.com/go-sql-driver/mysql@latest github.com/wneessen/go-mail@latest
COPY main.go .
RUN go mod tidy && CGO_ENABLED=0 go build -o /client .

FROM debian:stable-slim
COPY --from=build /client /client
ENTRYPOINT ["/client"]
