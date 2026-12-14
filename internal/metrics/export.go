package metrics

import (
	"fmt"
	"io"
	"net/http"
	"runtime"
	rtmetrics "runtime/metrics"
	"sort"
	"strings"
)

// Build becomes the labels of zt_build_info.
type Build struct {
	Service   string
	Role      string
	GoVersion string
	Revision  string
	Modified  bool
	MTLS      bool
	JWT       bool
}

// Exporter writes the Prometheus text format by hand, which keeps the client
// library and its goroutines out of the measured binary. It does no work
// between scrapes.
type Exporter struct {
	Stats      *Stats
	Build      Build
	CgroupRoot string // tests only
	ProcStat   string // tests only
}

func (e *Exporter) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	e.Write(w)
}

func (e *Exporter) Write(w io.Writer) {
	p := &printer{w: w}
	s := e.Stats

	p.family("zt_build_info", "gauge")
	p.sample("zt_build_info", labels{
		"service": e.Build.Service, "role": e.Build.Role,
		"go_version": e.Build.GoVersion, "revision": e.Build.Revision,
		"modified": fmt.Sprint(e.Build.Modified),
		"mtls":     onOff(e.Build.MTLS), "jwt": onOff(e.Build.JWT),
	}, 1)

	p.counter("zt_requests_total", s.Requests.Load())
	p.counter("zt_connections_accepted_total", s.ConnsAccepted.Load())
	p.counter("zt_connections_dialed_total", s.ConnsDialed.Load())
	p.family("zt_tls_handshakes_total", "counter")
	p.sample("zt_tls_handshakes_total", labels{"side": "server"}, float64(s.TLSHandshakesServer.Load()))
	p.sample("zt_tls_handshakes_total", labels{"side": "client"}, float64(s.TLSHandshakesClient.Load()))
	p.counter("zt_jwt_verifications_total", s.JWTVerifications.Load())
	p.counter("zt_jwt_issued_total", s.JWTIssued.Load())
	p.labeled("zt_authz_denied_total", "reason", s.AuthzDenied)
	p.labeled("zt_upstream_errors_total", "kind", s.UpstreamErrors)

	root := e.CgroupRoot
	if root == "" {
		root = DefaultCgroupRoot
	}
	cg := ReadCgroup(root)
	p.gauge("zt_cgroup_cpu_available", b2f(cg.CPU))
	if cg.CPU {
		p.counter("zt_cgroup_cpu_usage_usec", int64(cg.UsageUsec))
		p.counter("zt_cgroup_cpu_user_usec", int64(cg.UserUsec))
		p.counter("zt_cgroup_cpu_system_usec", int64(cg.SystemUsec))
		p.counter("zt_cgroup_cpu_nr_throttled", int64(cg.NrThrottled))
	}
	if cg.Memory {
		p.gauge("zt_cgroup_memory_current_bytes", float64(cg.MemoryCurrent))
	}
	if cg.MemoryPeakKnown {
		p.gauge("zt_cgroup_memory_peak_bytes", float64(cg.MemoryPeak))
	}
	if cg.MemoryStat {
		p.gauge("zt_cgroup_memory_anon_bytes", float64(cg.Anon))
		p.gauge("zt_cgroup_memory_inactive_file_bytes", float64(cg.InactiveFile))
	}

	procStat := e.ProcStat
	if procStat == "" {
		procStat = DefaultProcStat
	}
	host := ReadHostCPU(procStat)
	p.gauge("zt_host_cpu_available", b2f(host != nil))
	if host != nil {
		p.family("zt_host_cpu_ticks_total", "counter")
		for _, mode := range HostCPUModes {
			p.sample("zt_host_cpu_ticks_total", labels{"mode": mode}, float64(host[mode]))
		}
	}

	rt := []rtmetrics.Sample{
		{Name: "/gc/gogc:percent"},
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/cpu/classes/gc/total:cpu-seconds"},
		{Name: "/gc/heap/allocs:bytes"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	rtmetrics.Read(rt)
	p.gauge("zt_go_gomaxprocs", float64(runtime.GOMAXPROCS(0)))
	p.gauge("zt_go_gogc_percent", value(rt[0]))
	p.family("zt_go_gc_cycles_total", "counter")
	p.sample("zt_go_gc_cycles_total", nil, value(rt[1]))
	p.family("zt_go_gc_cpu_seconds_total", "counter")
	p.sample("zt_go_gc_cpu_seconds_total", nil, value(rt[2]))
	p.family("zt_go_heap_alloc_bytes_total", "counter")
	p.sample("zt_go_heap_alloc_bytes_total", nil, value(rt[3]))
	p.gauge("zt_go_heap_live_bytes", value(rt[4]))
	p.gauge("zt_go_memory_total_bytes", value(rt[5]))
}

func value(s rtmetrics.Sample) float64 {
	switch s.Value.Kind() {
	case rtmetrics.KindUint64:
		return float64(s.Value.Uint64())
	case rtmetrics.KindFloat64:
		return s.Value.Float64()
	}
	return 0
}

type labels map[string]string

type printer struct{ w io.Writer }

func (p *printer) family(name, kind string) {
	fmt.Fprintf(p.w, "# TYPE %s %s\n", name, kind)
}

func (p *printer) sample(name string, l labels, v float64) {
	if len(l) == 0 {
		fmt.Fprintf(p.w, "%s %s\n", name, formatValue(v))
		return
	}
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, len(keys))
	for i, k := range keys {
		pairs[i] = k + `="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(l[k]) + `"`
	}
	fmt.Fprintf(p.w, "%s{%s} %s\n", name, strings.Join(pairs, ","), formatValue(v))
}

func (p *printer) counter(name string, v int64) {
	p.family(name, "counter")
	p.sample(name, nil, float64(v))
}

func (p *printer) gauge(name string, v float64) {
	p.family(name, "gauge")
	p.sample(name, nil, v)
}

// labeled prints every label, zeros included, so a missing series never has
// to be read as zero.
func (p *printer) labeled(name, label string, l *Labeled) {
	p.family(name, "counter")
	for _, v := range l.Labels() {
		p.sample(name, labels{label: v}, float64(l.Get(v)))
	}
}

// formatValue prints integers without an exponent.
func formatValue(v float64) string {
	if v == float64(int64(v)) && v > -1e15 && v < 1e15 {
		return fmt.Sprintf("%d", int64(v))
	}
	return fmt.Sprintf("%g", v)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
