package main

import (
	"os"

	"lab4/demo"
)

func main() { os.Exit(demo.RunCLI(os.Stdout, os.Stderr, os.Args[1:])) }
