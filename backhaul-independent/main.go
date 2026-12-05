package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	path := flag.String("config", "", "path to the TOML configuration")
	check := flag.Bool("check", false, "validate the configuration and TLS files, then exit")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	c, err := loadConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	tlsConfig, err := c.tlsConfig()
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		fmt.Println("configuration valid")
		return
	}
	tuneForMemory()
	startProfile()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if c.Role == "server" {
		err = runServer(ctx, c, tlsConfig)
	} else {
		err = runClient(ctx, c, tlsConfig)
	}
	if err != nil {
		log.Fatal(err)
	}
}
