// Go libraries with the settings that their guides show. client CASE PORT
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	_ "github.com/lib/pq"
	"github.com/wneessen/go-mail"
)

const host = "server.test"

var password = os.Getenv("PASSWORD")

func main() {
	port, err := strconv.Atoi(os.Args[2])
	if err != nil {
		panic(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()

	url := fmt.Sprintf("postgres://app:%s@%s:%d/db", password, host, port)
	full := "?sslmode=verify-full&sslrootcert=" + os.Getenv("AUTHORITY")
	switch os.Args[1] {
	case "go-pgx-default":
		_, err = pgx.Connect(ctx, url)
	case "go-pgx-require":
		_, err = pgx.Connect(ctx, url+"?sslmode=require")
	case "go-pgx-fixed":
		_, err = pgx.Connect(ctx, url+full)
	case "go-libpq-default":
		err = ping(ctx, "postgres", url)
	case "go-libpq-require":
		err = ping(ctx, "postgres", url+"?sslmode=require")
	case "go-libpq-fixed":
		err = ping(ctx, "postgres", url+full)
	case "go-mysql-tls-true":
		err = ping(ctx, "mysql", mysqlAddress(port, "true"))
	case "go-mysql-tls-preferred":
		err = ping(ctx, "mysql", mysqlAddress(port, "preferred"))
	case "go-mail-starttls":
		err = sendMail(ctx, port)
	}
	fmt.Println(err)
}

func ping(ctx context.Context, driver, address string) error {
	db, err := sql.Open(driver, address)
	if err != nil {
		return err
	}
	return db.PingContext(ctx)
}

func mysqlAddress(port int, tls string) string {
	config := mysql.NewConfig()
	config.User, config.Passwd, config.DBName = "app", password, "db"
	config.Net, config.Addr = "tcp", fmt.Sprintf("%s:%d", host, port)
	config.TLSConfig = tls
	return config.FormatDSN()
}

func sendMail(ctx context.Context, port int) error {
	client, err := mail.NewClient(host, mail.WithPort(port), mail.WithSMTPAuth(mail.SMTPAuthPlain),
		mail.WithUsername("app"), mail.WithPassword(password))
	if err != nil {
		return err
	}
	return client.DialWithContext(ctx)
}
