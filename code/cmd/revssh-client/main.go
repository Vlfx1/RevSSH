package main

import (
	"os"

	"revssh/internal/client"
)

func main() { os.Exit(client.Main(os.Args[1:])) }
