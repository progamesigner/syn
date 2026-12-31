package main

import (
	"errors"
	"fmt"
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
		if len(os.Args) == 2 && os.Args[1] == "serve" {
			slog.Error(err.Error())
		} else {
			fmt.Fprintln(os.Stderr, "syn:", err)
		}
		os.Exit(1)
	}
}
