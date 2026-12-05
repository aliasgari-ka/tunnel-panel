package main

import (
	"log"
	"os"
	"runtime/pprof"
	"strconv"
	"time"
)

// startProfile writes profiles for tuning a test instance, never on by default: with
// BHI_CPUPROFILE=path it records the CPU for BHI_PROFILE_SECS seconds (default 60), and with
// BHI_HEAPPROFILE=path it writes the heap in use at the end of that time.
func startProfile() {
	cpu, heap := os.Getenv("BHI_CPUPROFILE"), os.Getenv("BHI_HEAPPROFILE")
	if cpu == "" && heap == "" {
		return
	}
	secs, err := strconv.Atoi(os.Getenv("BHI_PROFILE_SECS"))
	if err != nil || secs <= 0 {
		secs = 60
	}
	var f *os.File
	if cpu != "" {
		if f, err = os.Create(cpu); err != nil {
			log.Printf("cpu profile: %v", err)
			return
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			log.Printf("cpu profile: %v", err)
			f.Close()
			f = nil
		}
	}
	time.AfterFunc(time.Duration(secs)*time.Second, func() {
		if f != nil {
			pprof.StopCPUProfile()
			f.Close()
		}
		if heap != "" {
			if h, err := os.Create(heap); err == nil {
				pprof.Lookup("heap").WriteTo(h, 0)
				h.Close()
			}
		}
		log.Printf("profiles written")
	})
}
