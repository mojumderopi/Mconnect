package main

import (
	"fmt"
	"os"

	"github.com/pc-hub/pc-hub/internal/core"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "core" {
		if err := core.RunCoreService(); err != nil {
			fmt.Fprintln(os.Stderr, "core service failed:", err)
			os.Exit(1)
		}
		return
	}
	fmt.Println("PC Hub")
}
