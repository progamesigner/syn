package main

import (
	"errors"
	"log/slog"
	"os"

	"github.com/progamesigner/syn/internal/syn"
)

var version = "dev"

func main() {
	err := syn.Run(version, os.Args[1:], os.Stdin, os.Stdout)
	if code, ok := errors.AsType[syn.ExitCode](err); ok {
		os.Exit(int(code))
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}
