package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"coursework/crypto/internal/client"
)

func main() {
	serverURL := flag.String("url", "http://127.0.0.1:8080", "адрес сервера CryptoStorage (для удалённого сервера используйте HTTPS)")
	flag.Parse()

	api, err := client.New(*serverURL, nil)
	if err == nil {
		err = client.Run(context.Background(), api)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "CryptoStorage:", err)
		os.Exit(1)
	}
}
