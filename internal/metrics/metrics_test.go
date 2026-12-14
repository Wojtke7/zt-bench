package metrics

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func render(e *Exporter) map[string]string {
	var buf bytes.Buffer
	e.Write(&buf)
	out := map[string]string{}
	for _, line := range strings.Split(buf.String(), "\n") {
		if i := strings.LastIndexByte(line, ' '); i > 0 && !strings.HasPrefix(line, "#") {
			out[line[:i]] = line[i+1:]
		}
	}
	return out
}

var cgroupFiles = map[string]string{
	"cpu.stat":       "usage_usec 5199\nuser_usec 1299\nsystem_usec 3900\nnr_periods 0\nnr_throttled 3\n",
	"memory.current": "1048576\n",
	"memory.peak":    "2097152\n",
	"memory.stat":    "anon 786432\nfile 262144\ninactive_file 65536\n",
	"stat":           "cpu  133 2 85 1298 90 4 14 1 0 0\ncpu0 10 0 5 100 1 0 2 0 0 0\n",
}

func TestExporter(t *testing.T) {
	st := New()
	st.Requests.Add(7)
	st.ConnsDialed.Add(1)
	st.TLSHandshakesServer.Add(2)
	st.AuthzDenied.Inc(ReasonCallerNotAllowed)
	st.UpstreamErrors.Inc(KindTimeout)

	dir := writeFiles(t, cgroupFiles)
	got := render(&Exporter{
		Stats:      st,
		Build:      Build{Service: "s1", Role: "hop", GoVersion: "go1.27.4", Revision: "abc", MTLS: true},
		CgroupRoot: dir,
		ProcStat:   filepath.Join(dir, "stat"),
	})

	want := map[string]string{
		`zt_build_info{go_version="go1.27.4",jwt="off",modified="false",mtls="on",revision="abc",role="hop",service="s1"}`: "1",
		`zt_requests_total`:                                  "7",
		`zt_connections_dialed_total`:                        "1",
		`zt_tls_handshakes_total{side="server"}`:             "2",
		`zt_authz_denied_total{reason="caller_not_allowed"}`: "1",
		`zt_authz_denied_total{reason="token_invalid"}`:      "0",
		`zt_upstream_errors_total{kind="timeout"}`:           "1",
		`zt_cgroup_cpu_available`:                            "1",
		`zt_cgroup_cpu_usage_usec`:                           "5199",
		`zt_cgroup_cpu_nr_throttled`:                         "3",
		`zt_cgroup_memory_current_bytes`:                     "1048576",
		`zt_cgroup_memory_peak_bytes`:                        "2097152",
		`zt_cgroup_memory_inactive_file_bytes`:               "65536",
		`zt_host_cpu_ticks_total{mode="softirq"}`:            "14",
		`zt_go_gogc_percent`:                                 "100",
	}
	for series, value := range want {
		if got[series] != value {
			t.Errorf("%s = %q, want %q", series, got[series], value)
		}
	}
}

func TestExporterWithoutCgroup(t *testing.T) {
	dir := t.TempDir()
	got := render(&Exporter{Stats: New(), CgroupRoot: dir, ProcStat: filepath.Join(dir, "stat")})
	if got["zt_cgroup_cpu_available"] != "0" || got["zt_host_cpu_available"] != "0" {
		t.Errorf("available = %q / %q, want 0 / 0", got["zt_cgroup_cpu_available"], got["zt_host_cpu_available"])
	}
	if _, ok := got["zt_cgroup_cpu_usage_usec"]; ok {
		t.Error("CPU usage printed without a cgroup")
	}
}
