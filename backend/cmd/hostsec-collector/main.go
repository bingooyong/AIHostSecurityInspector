package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/bingooyong/AIHostSecurityInspector/backend/internal/collectorcommand"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	var code int
	if original, ok := os.LookupEnv("SSH_ORIGINAL_COMMAND"); ok {
		code = collectorcommand.RunSSH(ctx, original, os.Stdout, os.Stderr)
	} else {
		code = collectorcommand.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	}
	stop()
	os.Exit(code)
}
