//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("myhomeip-setup is only supported on Windows")
}
