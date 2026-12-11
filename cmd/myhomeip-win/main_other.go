//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("myhomeip-win is only supported on Windows")
}
