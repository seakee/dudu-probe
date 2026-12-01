package collector

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGCPIPv6DMIDetectionAndRequestContract(t *testing.T) {
	tmpSys := t.TempDir()
	dmiDir := filepath.Join(tmpSys, "class", "dmi", "id")
	if err := os.MkdirAll(dmiDir, 0o755); err != nil {
		t.Fatalf("mkdir dmi: %v", err)
	}
	t.Setenv("HOST_SYS", tmpSys)

	if err := os.WriteFile(filepath.Join(dmiDir, "sys_vendor"), []byte("Google\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dmiDir, "product_name"), []byte("Google Compute Engine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := detectLinuxDMI("/"); got != dmiGCP {
		t.Fatalf("expected dmiGCP, got %v", got)
	}

	// 验证请求头 Metadata-Flavor: Google、禁止跟随重定向、以及校验响应头 Metadata-Flavor: Google
	var reqCount atomic.Int32
	var seenFlavor atomic.Value
	var ociHits atomic.Int32
	ociSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ociHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ociSrv.Close()

	mac, _ := net.ParseMAC("42:01:0a:92:00:02")
	var mode atomic.Int32 // 0=ok, 1=missing response header, 2=redirect
	gcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		seenFlavor.Store(r.Header.Get(gcpIMDSFlavorHeader))
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1:0:0"]}]`))
			return
		case 2:
			w.Header().Set("Location", "/redirected")
			w.WriteHeader(http.StatusFound)
			return
		default:
			w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"accessConfigs":[{"externalIp":"34.146.114.184","type":"ONE_TO_ONE_NAT"}],"ip":"10.146.0.2","ipv6":["2600:1900:4050:d06:0:1::/96"],"ipv6s":["2600:1900:4050:d06:0:1:0:0"],"mac":"42:01:0a:92:00:02"}]`))
		}
	}))
	defer gcpSrv.Close()

	now := time.Unix(1700010000, 0)
	obs := newOCIIPv6Observer("/")
	obs.goos = "linux"
	obs.imdsURL = ociSrv.URL
	obs.gcpIMDSURL = gcpSrv.URL
	obs.httpClient = newOCIIMDSClient(time.Second)
	obs.now = func() time.Time { return now }
	obs.interfacesFn = func() ([]localInterface, error) {
		return []localInterface{{
			Index:        2,
			Name:         "ens4",
			HardwareAddr: mac,
			Flags:        net.FlagUp | net.FlagRunning,
			IPv6Addrs: []localIPv6Addr{
				{Addr: netip.MustParseAddr("2600:1900:4050:d06:0:1::"), Scope: linuxIPv6ScopeGlobal, Flags: 0x00},
			},
		}}, nil
	}

	got := obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateObserved {
		t.Fatalf("expected observed on GCP, got %+v", got)
	}
	if got.Address != "2600:1900:4050:d06:0:1::" {
		t.Fatalf("expected canonical IPv6 address 2600:1900:4050:d06:0:1::, got %q", got.Address)
	}
	if !slices.Equal(got.Assigned, []string{"2600:1900:4050:d06:0:1::"}) {
		t.Fatalf("unexpected assigned: %+v", got.Assigned)
	}
	if ociHits.Load() != 0 {
		t.Fatalf("expected 0 OCI IMDS hits when DMI is GCP, got %d", ociHits.Load())
	}
	if flavor, _ := seenFlavor.Load().(string); flavor != gcpIMDSFlavorValue {
		t.Fatalf("expected Metadata-Flavor=%q, got %q", gcpIMDSFlavorValue, flavor)
	}

	// 缺少响应头 Metadata-Flavor: Google 必须判为 unavailable
	mode.Store(1)
	now = now.Add(60 * time.Second)
	got = obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateUnavailable {
		t.Fatalf("expected unavailable when response lacks Metadata-Flavor header, got %+v", got)
	}

	// 重定向同样不得跟随并判为 unavailable
	mode.Store(2)
	now = now.Add(60 * time.Second)
	got = obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateUnavailable {
		t.Fatalf("expected unavailable on redirect, got %+v", got)
	}
	if reqCount.Load() != 3 {
		t.Fatalf("expected 3 GCP metadata requests without following redirect, got %d", reqCount.Load())
	}
}

func TestGCPIPv6ObservationEmptyULAStaleLeaseAndRecovery(t *testing.T) {
	mac, _ := net.ParseMAC("42:01:0a:92:00:02")
	var payload atomic.Value
	payload.Store(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02"}]`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
		_, _ = w.Write([]byte(payload.Load().(string)))
	}))
	defer srv.Close()

	var localIPv6 atomic.Value
	localIPv6.Store("2600:1900:4050:d06::") // 模拟尚未续约的旧 DHCPv6 地址

	now := time.Unix(1700020000, 0)
	obs := newOCIIPv6Observer("/")
	obs.goos = "linux"
	obs.gcpIMDSURL = srv.URL
	obs.httpClient = newOCIIMDSClient(time.Second)
	obs.dmiDetectFn = func() dmiPlatform { return dmiGCP }
	obs.now = func() time.Time { return now }
	obs.interfacesFn = func() ([]localInterface, error) {
		return []localInterface{{
			Index:        2,
			Name:         "ens4",
			HardwareAddr: mac,
			Flags:        net.FlagUp | net.FlagRunning,
			IPv6Addrs: []localIPv6Addr{
				{Addr: netip.MustParseAddr(localIPv6.Load().(string)), Scope: linuxIPv6ScopeGlobal, Flags: 0x00},
			},
		}}, nil
	}

	// 1. IPv4-only（省略 ipv6s）-> 权威 observed + 空 assigned
	got := obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateObserved || got.Address != "" || len(got.Assigned) != 0 {
		t.Fatalf("expected authoritative empty observed for IPv4-only GCP VM, got %+v", got)
	}

	// 2. 仅包含内部 ULA IPv6（fd20:...）-> 过滤后为空 assigned
	payload.Store(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["fd20:3d8:3d29:0:0:1:0:0"]}]`)
	now = now.Add(60 * time.Second)
	got = obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateObserved || got.Address != "" || len(got.Assigned) != 0 {
		t.Fatalf("expected ULA-only GCP VM to produce empty assigned, got %+v", got)
	}

	// 3. 元数据已分配新公网 IPv6，但本机网卡仍滞留旧租约 -> 上报 assigned 但 address 为空（阻止发布不可达旧地址）
	payload.Store(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1:0:0"]}]`)
	now = now.Add(60 * time.Second)
	got = obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateObserved || got.Address != "" || !slices.Equal(got.Assigned, []string{"2600:1900:4050:d06:0:1::"}) {
		t.Fatalf("expected stale local lease to keep address empty while reporting assigned, got %+v", got)
	}

	// 4. 本机网卡续约绑定一致地址 -> 立即上报有效 address
	localIPv6.Store("2600:1900:4050:d06:0:1::")
	now = now.Add(60 * time.Second)
	got = obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateObserved || got.Address != "2600:1900:4050:d06:0:1::" {
		t.Fatalf("expected valid address once ens4 binds assigned IPv6, got %+v", got)
	}
}

func TestGCPIPv6ObservationMultiNICSourceIPMatching(t *testing.T) {
	mac0, _ := net.ParseMAC("42:01:0a:92:00:02")
	mac1, _ := net.ParseMAC("42:01:0a:92:01:02")

	body := `[
		{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1:0:0"]},
		{"ip":"10.146.1.2","mac":"42:01:0a:92:01:02","ipv6s":["2600:1900:4050:d06:0:2:0:0"]}
	]`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	ifaces := []localInterface{
		{
			Index: 2, Name: "ens4", HardwareAddr: mac0, Flags: net.FlagUp | net.FlagRunning,
			IPv6Addrs: []localIPv6Addr{{Addr: netip.MustParseAddr("2600:1900:4050:d06:0:1::"), Scope: linuxIPv6ScopeGlobal, Flags: 0x00}},
		},
		{
			Index: 3, Name: "ens5", HardwareAddr: mac1, Flags: net.FlagUp | net.FlagRunning,
			IPv6Addrs: []localIPv6Addr{{Addr: netip.MustParseAddr("2600:1900:4050:d06:0:2::"), Scope: linuxIPv6ScopeGlobal, Flags: 0x00}},
		},
	}

	// 源 IP 匹配第二块网卡 -> 选中第二块网卡的 IPv6
	obs := newOCIIPv6Observer("/")
	obs.goos = "linux"
	obs.gcpIMDSURL = srv.URL
	obs.httpClient = newSourceIPHTTPClient(time.Second, "10.146.1.2")
	obs.dmiDetectFn = func() dmiPlatform { return dmiGCP }
	obs.interfacesFn = func() ([]localInterface, error) { return ifaces, nil }

	got := obs.Observe(context.Background(), true)
	if got == nil || got.State != IPv6ObservationStateObserved || got.Address != "2600:1900:4050:d06:0:2::" {
		t.Fatalf("expected nic1 IPv6 on matching source IP 10.146.1.2, got %+v", got)
	}

	// 源 IP 不匹配任何网卡 -> unavailable
	obsMismatch := newOCIIPv6Observer("/")
	obsMismatch.goos = "linux"
	obsMismatch.gcpIMDSURL = srv.URL
	obsMismatch.httpClient = newSourceIPHTTPClient(time.Second, "10.146.9.9")
	obsMismatch.dmiDetectFn = func() dmiPlatform { return dmiGCP }
	obsMismatch.interfacesFn = func() ([]localInterface, error) { return ifaces, nil }

	gotMismatch := obsMismatch.Observe(context.Background(), true)
	if gotMismatch == nil || gotMismatch.State != IPv6ObservationStateUnavailable {
		t.Fatalf("expected unavailable on unmatched source IP, got %+v", gotMismatch)
	}
}

func TestGCPIPv6ObservationUnknownDMIFallbackLockAndBackoff(t *testing.T) {
	// 1. 未知 DMI（如未挂载 /sys 的 GCP 容器）：OCI 404 后自动回退 GCP 并锁定，后续不再请求 OCI
	mac, _ := net.ParseMAC("42:01:0a:92:00:02")
	var ociHits atomic.Int32
	var gcpHits atomic.Int32
	var failGCP atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oci":
			ociHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case "/gcp":
			gcpHits.Add(1)
			if failGCP.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
			_, _ = w.Write([]byte(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1:0:0"]}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	now := time.Unix(1700030000, 0)
	obs := newOCIIPv6Observer("/")
	obs.goos = "linux"
	obs.imdsURL = srv.URL + "/oci"
	obs.gcpIMDSURL = srv.URL + "/gcp"
	obs.httpClient = newOCIIMDSClient(time.Second)
	obs.dmiDetectFn = func() dmiPlatform { return dmiUnknown }
	obs.now = func() time.Time { return now }
	obs.interfacesFn = func() ([]localInterface, error) {
		return []localInterface{{
			Index: 2, Name: "ens4", HardwareAddr: mac, Flags: net.FlagUp | net.FlagRunning,
			IPv6Addrs: []localIPv6Addr{{Addr: netip.MustParseAddr("2600:1900:4050:d06:0:1::"), Scope: linuxIPv6ScopeGlobal, Flags: 0x00}},
		}}, nil
	}

	got := obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateObserved || got.Address != "2600:1900:4050:d06:0:1::" {
		t.Fatalf("expected unknown DMI container to auto-confirm GCP, got %+v", got)
	}
	if ociHits.Load() != 1 || gcpHits.Load() != 1 {
		t.Fatalf("expected 1 OCI probe + 1 GCP probe on first discovery, got oci=%d gcp=%d", ociHits.Load(), gcpHits.Load())
	}

	// 确认锁定 GCP 后，下次瞬时故障直接走 GCP 并回报 unavailable，不再碰 OCI
	failGCP.Store(true)
	now = now.Add(60 * time.Second)
	got = obs.Observe(context.Background(), false)
	if got == nil || got.State != IPv6ObservationStateUnavailable {
		t.Fatalf("expected unavailable after locked GCP fails transiently, got %+v", got)
	}
	if ociHits.Load() != 1 || gcpHits.Load() != 2 {
		t.Fatalf("expected locked GCP not to re-probe OCI, got oci=%d gcp=%d", ociHits.Load(), gcpHits.Load())
	}

	// 2. 未知 DMI 且 OCI 与 GCP 均 404 -> 返回 nil 且 3 次后进入 30m 退避
	var bothFailHits atomic.Int32
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bothFailHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv404.Close()

	now2 := time.Unix(1700040000, 0)
	obs404 := newOCIIPv6Observer("/")
	obs404.goos = "linux"
	obs404.imdsURL = srv404.URL + "/oci"
	obs404.gcpIMDSURL = srv404.URL + "/gcp"
	obs404.httpClient = newOCIIMDSClient(time.Second)
	obs404.dmiDetectFn = func() dmiPlatform { return dmiUnknown }
	obs404.now = func() time.Time { return now2 }

	for range 4 {
		if res := obs404.Observe(context.Background(), false); res != nil {
			t.Fatalf("expected nil on dual 404 unknown platform, got %+v", res)
		}
		now2 = now2.Add(60 * time.Second)
	}
	// 3 次快速尝试 × 2 个元数据端点 = 6 次请求，第 4 次在 30m 退避期内应为 0 请求
	if bothFailHits.Load() != ociUnconfirmedMaxFast*2 {
		t.Fatalf("expected %d hits before 30m backoff, got %d", ociUnconfirmedMaxFast*2, bothFailHits.Load())
	}
}

func TestParsePrimaryGCPNICObservationInvalidPayloads(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "empty", body: ""},
		{name: "empty array", body: "[]"},
		{name: "null entry", body: "[null]"},
		{name: "missing mac", body: `[{"ip":"10.146.0.2","ipv6s":["2600:1900:4050:d06:0:1:0:0"]}]`},
		{name: "invalid mac", body: `[{"ip":"10.146.0.2","mac":"bad-mac"}]`},
		{name: "invalid ip", body: `[{"ip":"not-an-ip","mac":"42:01:0a:92:00:02"}]`},
		{name: "invalid ipv6 entry", body: `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1::/96"]}]`},
		{name: "empty ipv6 entry", body: `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":[""]}]`},
		{name: "ipv4 in ipv6s", body: `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["34.146.114.184"]}]`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parsePrimaryGCPNICObservation([]byte(tc.body), netip.MustParseAddr("10.146.0.2")); err == nil {
				t.Fatalf("expected error for %s payload %q", tc.name, tc.body)
			}
		})
	}
}

func TestGCPIPv6UnknownDMISharedTimeoutBudgetAndBackoff(t *testing.T) {
	var ociHits atomic.Int32
	var gcpHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oci":
			ociHits.Add(1)
			select {
			case <-r.Context().Done():
				return
			case <-time.After(400 * time.Millisecond):
			}
			w.WriteHeader(http.StatusNotFound)
		case "/gcp":
			gcpHits.Add(1)
			w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
			_, _ = w.Write([]byte(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1:0:0"]}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	now := time.Unix(1700050000, 0)
	obs := newOCIIPv6Observer("/")
	obs.goos = "linux"
	obs.imdsURL = srv.URL + "/oci"
	obs.gcpIMDSURL = srv.URL + "/gcp"
	obs.imdsTimeout = 70 * time.Millisecond
	obs.httpClient = newOCIIMDSClient(time.Second)
	obs.dmiDetectFn = func() dmiPlatform { return dmiUnknown }
	obs.now = func() time.Time { return now }

	for i := range ociUnconfirmedMaxFast {
		start := time.Now()
		got := obs.Observe(context.Background(), false)
		elapsed := time.Since(start)
		if got != nil {
			t.Fatalf("attempt %d expected nil on hanging link-local IMDS, got %+v", i, got)
		}
		if elapsed > 200*time.Millisecond {
			t.Fatalf("attempt %d exceeded shared imdsTimeout budget: elapsed=%s", i, elapsed)
		}
		now = now.Add(60 * time.Second)
	}
	if ociHits.Load() != ociUnconfirmedMaxFast {
		t.Fatalf("expected %d OCI attempts, got %d", ociUnconfirmedMaxFast, ociHits.Load())
	}
	if gcpHits.Load() != 0 {
		t.Fatalf("expected 0 GCP hits after shared timeout budget expired on OCI, got %d", gcpHits.Load())
	}

	// 第 4 次在 30m 退避窗口内不应继续探测
	if got := obs.Observe(context.Background(), false); got != nil {
		t.Fatalf("expected nil during 30m backoff, got %+v", got)
	}
	if ociHits.Load() != ociUnconfirmedMaxFast || gcpHits.Load() != 0 {
		t.Fatalf("expected no probes during 30m backoff, got oci=%d gcp=%d", ociHits.Load(), gcpHits.Load())
	}
}

func TestGCPIPv6CallerDeadlineDuringGCPPhase(t *testing.T) {
	mac, _ := net.ParseMAC("42:01:0a:92:00:02")
	var gcpDelayMS atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oci" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if d := time.Duration(gcpDelayMS.Load()) * time.Millisecond; d > 0 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(d):
			}
		}
		w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
		_, _ = w.Write([]byte(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1:0:0"]}]`))
	}))
	defer srv.Close()

	// 1. dmiUnknown: OCI 快速 404 后在 GCP 阶段触发调用方超时 -> 不累计退避失败
	now := time.Unix(1700060000, 0)
	obsUnknown := newOCIIPv6Observer("/")
	obsUnknown.goos = "linux"
	obsUnknown.imdsURL = srv.URL + "/oci"
	obsUnknown.gcpIMDSURL = srv.URL + "/gcp"
	obsUnknown.imdsTimeout = 200 * time.Millisecond
	obsUnknown.httpClient = newOCIIMDSClient(time.Second)
	obsUnknown.dmiDetectFn = func() dmiPlatform { return dmiUnknown }
	obsUnknown.now = func() time.Time { return now }
	obsUnknown.interfacesFn = func() ([]localInterface, error) {
		return []localInterface{{
			Index: 2, Name: "ens4", HardwareAddr: mac, Flags: net.FlagUp | net.FlagRunning,
			IPv6Addrs: []localIPv6Addr{{Addr: netip.MustParseAddr("2600:1900:4050:d06:0:1::"), Scope: linuxIPv6ScopeGlobal, Flags: 0x00}},
		}}, nil
	}

	gcpDelayMS.Store(300)
	for range 4 {
		shortCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		got := obsUnknown.Observe(shortCtx, false)
		cancel()
		if got != nil {
			t.Fatalf("expected nil on caller deadline in GCP phase, got %+v", got)
		}
	}
	obsUnknown.mu.Lock()
	failures := obsUnknown.unconfirmedFailures
	obsUnknown.mu.Unlock()
	if failures != 0 {
		t.Fatalf("expected 0 unconfirmedFailures on caller expiry during GCP phase, got %d", failures)
	}

	// 2. dmiGCP: 已有缓存后遇到调用方超时 -> 保留旧缓存且不推进下一次刷新
	gcpDelayMS.Store(0)
	first := obsUnknown.Observe(context.Background(), false)
	if first == nil || first.State != IPv6ObservationStateObserved || first.ObservedAt != 1700060000 {
		t.Fatalf("expected healthy GCP observation after caller expiry, got %+v", first)
	}

	now = now.Add(60 * time.Second)
	gcpDelayMS.Store(300)
	shortCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	cached := obsUnknown.Observe(shortCtx, false)
	cancel()
	if cached == nil || cached.ObservedAt != 1700060000 {
		t.Fatalf("expected prior GCP cache preserved on caller expiry, got %+v", cached)
	}

	gcpDelayMS.Store(0)
	refreshed := obsUnknown.Observe(context.Background(), false)
	if refreshed == nil || refreshed.ObservedAt != now.Unix() {
		t.Fatalf("expected immediate GCP refresh on next healthy call, got %+v", refreshed)
	}
}

func TestGCPIPv6SecurityHeadersBodyCapCardinalityNormalizationAndDMI(t *testing.T) {
	// 1. DMI 负例：sys_vendor=Google 但非 GCE（如 Pixelbook）不应误判为 dmiGCP
	tmpSys := t.TempDir()
	dmiDir := filepath.Join(tmpSys, "class", "dmi", "id")
	if err := os.MkdirAll(dmiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOST_SYS", tmpSys)
	_ = os.WriteFile(filepath.Join(dmiDir, "sys_vendor"), []byte("Google\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dmiDir, "product_name"), []byte("Pixelbook\n"), 0o644)
	if got := detectLinuxDMI("/"); got != dmiUnknown {
		t.Fatalf("expected dmiUnknown for Google Pixelbook, got %v", got)
	}

	// 2. 错误/冲突 Metadata-Flavor 响应头与超大响应体（>1MiB）均必须判为 unavailable
	var caseMode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch caseMode.Load() {
		case 0: // wrong flavor value
			w.Header().Set(gcpIMDSFlavorHeader, "AWS")
			_, _ = w.Write([]byte(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02"}]`))
		case 1: // conflicting duplicate headers
			w.Header().Add(gcpIMDSFlavorHeader, "Google")
			w.Header().Add(gcpIMDSFlavorHeader, "Other")
			_, _ = w.Write([]byte(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02"}]`))
		case 2: // >1MiB response body
			w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
			_, _ = w.Write([]byte(strings.Repeat("a", ociIMDSMaxBodyBytes+16)))
		}
	}))
	defer srv.Close()

	for mode := int32(0); mode <= 2; mode++ {
		caseMode.Store(mode)
		obs := newOCIIPv6Observer("/")
		obs.goos = "linux"
		obs.gcpIMDSURL = srv.URL
		obs.httpClient = newOCIIMDSClient(time.Second)
		obs.dmiDetectFn = func() dmiPlatform { return dmiGCP }
		got := obs.Observe(context.Background(), true)
		if got == nil || got.State != IPv6ObservationStateUnavailable {
			t.Fatalf("mode %d expected unavailable, got %+v", mode, got)
		}
	}

	// 3. 解析边界：IPv4-mapped、带 zone IPv6、超出 128 上限、多网卡重复 IP 与缺失源 IP
	invalidCases := []struct {
		name     string
		body     string
		sourceIP netip.Addr
	}{
		{
			name:     "ipv4-mapped",
			body:     `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["::ffff:34.146.114.184"]}]`,
			sourceIP: netip.MustParseAddr("10.146.0.2"),
		},
		{
			name:     "zone-scoped",
			body:     `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1::%ens4"]}]`,
			sourceIP: netip.MustParseAddr("10.146.0.2"),
		},
		{
			name:     "multi-nic duplicate private ip",
			body:     `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02"},{"ip":"10.146.0.2","mac":"42:01:0a:92:01:02"}]`,
			sourceIP: netip.MustParseAddr("10.146.0.2"),
		},
		{
			name:     "multi-nic missing source ip",
			body:     `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02"},{"ip":"10.146.1.2","mac":"42:01:0a:92:01:02"}]`,
			sourceIP: netip.Addr{},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parsePrimaryGCPNICObservation([]byte(tc.body), tc.sourceIP); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// 超过 128 个 ipv6s 条目必须拒绝
	var overCap []string
	for i := range ociMaxAssignedAddrs + 1 {
		overCap = append(overCap, fmt.Sprintf(`"2600:1900:4050:d06::%x"`, i+1))
	}
	overCapBody := `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":[` + strings.Join(overCap, ",") + `]}]`
	if _, _, err := parsePrimaryGCPNICObservation([]byte(overCapBody), netip.MustParseAddr("10.146.0.2")); err == nil {
		t.Fatalf("expected error when ipv6s exceeds max cap %d", ociMaxAssignedAddrs)
	}

	// 混合 ULA + 重复非规范化公网 IPv6 -> 过滤 ULA、去重并按字典序排序
	mixedBody := `[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["fd20::1","2600:1900:4050:d06:0:2:0:0","2600:1900:4050:d06:0:1:0:0","2600:1900:4050:d06:0:1::"]}]`
	_, assigned, err := parsePrimaryGCPNICObservation([]byte(mixedBody), netip.MustParseAddr("10.146.0.2"))
	if err != nil {
		t.Fatalf("unexpected error on mixed ULA + public IPv6: %v", err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("2600:1900:4050:d06:0:1::"),
		netip.MustParseAddr("2600:1900:4050:d06:0:2::"),
	}
	if !slices.Equal(assigned, want) {
		t.Fatalf("expected deduplicated sorted public IPv6 %v, got %v", want, assigned)
	}
}

func TestGCPIPv6ConcurrentObserveRace(t *testing.T) {
	mac, _ := net.ParseMAC("42:01:0a:92:00:02")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oci" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
		_, _ = w.Write([]byte(`[{"ip":"10.146.0.2","mac":"42:01:0a:92:00:02","ipv6s":["2600:1900:4050:d06:0:1:0:0"]}]`))
	}))
	defer srv.Close()

	obs := newOCIIPv6Observer("/")
	obs.goos = "linux"
	obs.imdsURL = srv.URL + "/oci"
	obs.gcpIMDSURL = srv.URL + "/gcp"
	obs.httpClient = newOCIIMDSClient(time.Second)
	obs.dmiDetectFn = func() dmiPlatform { return dmiUnknown }
	obs.interfacesFn = func() ([]localInterface, error) {
		return []localInterface{{
			Index: 2, Name: "ens4", HardwareAddr: mac, Flags: net.FlagUp | net.FlagRunning,
			IPv6Addrs: []localIPv6Addr{{Addr: netip.MustParseAddr("2600:1900:4050:d06:0:1::"), Scope: linuxIPv6ScopeGlobal, Flags: 0x00}},
		}}, nil
	}

	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx := context.Background()
			if idx%4 == 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			_ = obs.Observe(ctx, idx%3 == 0)
		}(i)
	}
	wg.Wait()

	got := obs.Observe(context.Background(), true)
	if got == nil || got.State != IPv6ObservationStateObserved || got.Address != "2600:1900:4050:d06:0:1::" {
		t.Fatalf("expected valid GCP observation after concurrent calls, got %+v", got)
	}
}
