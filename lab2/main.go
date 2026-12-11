package main

import (
	"os"

	"lab2/demo"
)

func main() { os.Exit(demo.RunCLI(os.Stdout, os.Stderr, os.Args[1:])) }
