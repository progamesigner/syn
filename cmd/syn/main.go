package main

import (
	"log"
	"os"

	"github.com/progamesigner/syn/internal/syn"
)

var version = "dev"

func main() {
	if err := syn.Run(version, os.Args[1:], os.Stdout); err != nil {
		log.Fatal(err)
	}
}
