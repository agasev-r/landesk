//go:build !linux

package main

import "runtime"

func readHostMetrics() HostMetrics {
	return HostMetrics{
		CPUCores: runtime.NumCPU(),
	}
}
