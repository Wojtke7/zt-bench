package metrics

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The service reads its own cgroup v2 files, so CPU and request counters
// come from the same scrape.
const DefaultCgroupRoot = "/sys/fs/cgroup"

type Cgroup struct {
	CPU         bool // cpu.stat readable
	UsageUsec   uint64
	UserUsec    uint64
	SystemUsec  uint64
	NrThrottled uint64

	Memory          bool // memory.current readable
	MemoryCurrent   uint64
	MemoryPeak      uint64
	MemoryPeakKnown bool
	MemoryStat      bool // memory.stat readable
	Anon            uint64
	InactiveFile    uint64 // working set = current - inactive_file
}

func ReadCgroup(root string) Cgroup {
	var c Cgroup
	if data, err := os.ReadFile(filepath.Join(root, "cpu.stat")); err == nil {
		f := parseFlatKeyed(data)
		if usage, ok := f["usage_usec"]; ok {
			c.CPU = true
			c.UsageUsec, c.UserUsec, c.SystemUsec = usage, f["user_usec"], f["system_usec"]
			c.NrThrottled = f["nr_throttled"]
		}
	}
	c.MemoryCurrent, c.Memory = readUint(filepath.Join(root, "memory.current"))
	c.MemoryPeak, c.MemoryPeakKnown = readUint(filepath.Join(root, "memory.peak"))
	if data, err := os.ReadFile(filepath.Join(root, "memory.stat")); err == nil {
		f := parseFlatKeyed(data)
		if anon, ok := f["anon"]; ok {
			c.MemoryStat = true
			c.Anon, c.InactiveFile = anon, f["inactive_file"]
		}
	}
	return c
}

// Host-wide CPU time (USER_HZ ticks). Kernel network work in softirq is not
// reliably charged to the container that caused it.
const DefaultProcStat = "/proc/stat"

var HostCPUModes = []string{"user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"}

func ReadHostCPU(path string) map[string]uint64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 1+len(HostCPUModes) || fields[0] != "cpu" {
		return nil
	}
	out := make(map[string]uint64, len(HostCPUModes))
	for i, mode := range HostCPUModes {
		n, err := strconv.ParseUint(fields[i+1], 10, 64)
		if err != nil {
			return nil
		}
		out[mode] = n
	}
	return out
}

func parseFlatKeyed(data []byte) map[string]uint64 {
	out := map[string]uint64{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if !ok {
			continue
		}
		if n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64); err == nil {
			out[key] = n
		}
	}
	return out
}

func readUint(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	return n, err == nil
}
