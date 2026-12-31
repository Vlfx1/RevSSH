package main

import (
	"os"

	"revssh/internal/server"
)

func main() { os.Exit(server.Main(os.Args)) }
