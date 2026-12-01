package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/seakee/dudu-probe/internal/version"
)

const (
	gcpIMDSNICsURL      = "http://169.254.169.254/computeMetadata/v1/instance/network-interfaces/?recursive=true"
	gcpIMDSFlavorHeader = "Metadata-Flavor"
	gcpIMDSFlavorValue  = "Google"
	gcpDMIProductName   = "Google Compute Engine"
)

type gcpNIC struct {
	IP    string   `json:"ip"`
	MAC   string   `json:"mac"`
	IPv6s []string `json:"ipv6s"`
}

func (o *ociIPv6Observer) sampleGCP(ctx, fetchCtx context.Context, confirmed bool, prevAddr netip.Addr) (*IPv6Observation, dmiPlatform, netip.Addr) {
	body, _, sourceIP, err := o.fetchGCPNICs(fetchCtx)
	if err != nil {
		if !confirmed {
			return nil, dmiUnknown, netip.Addr{}
		}
		return &IPv6Observation{
			State:      IPv6ObservationStateUnavailable,
			ObservedAt: o.now().Unix(),
		}, dmiUnknown, netip.Addr{}
	}
	if ctx.Err() != nil {
		return nil, dmiUnknown, netip.Addr{}
	}

	nicMAC, assigned, err := parsePrimaryGCPNICObservation(body, sourceIP)
	if err != nil {
		if !confirmed {
			return nil, dmiUnknown, netip.Addr{}
		}
		return &IPv6Observation{
			State:      IPv6ObservationStateUnavailable,
			ObservedAt: o.now().Unix(),
		}, dmiUnknown, netip.Addr{}
	}

	return o.finishCloudIPv6Sample(ctx, dmiGCP, nicMAC, assigned, prevAddr)
}

func (o *ociIPv6Observer) fetchGCPNICs(ctx context.Context) ([]byte, int, netip.Addr, error) {
	if strings.TrimSpace(o.gcpIMDSURL) == "" {
		return nil, 0, netip.Addr{}, errors.New("GCP Metadata URL 未配置")
	}
	timeout := o.imdsTimeout
	if timeout <= 0 {
		timeout = ociIMDSTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var localAddrMu sync.Mutex
	var sourceIP netip.Addr
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn == nil {
				return
			}
			if addr, ok := ipv4FromNetAddr(info.Conn.LocalAddr()); ok {
				localAddrMu.Lock()
				sourceIP = addr
				localAddrMu.Unlock()
			}
		},
	}
	traceCtx := httptrace.WithClientTrace(reqCtx, trace)

	req, err := http.NewRequestWithContext(traceCtx, http.MethodGet, o.gcpIMDSURL, nil)
	if err != nil {
		return nil, 0, netip.Addr{}, err
	}
	req.Header.Set(gcpIMDSFlavorHeader, gcpIMDSFlavorValue)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "dudu-probe/"+version.Version)

	client := o.httpClient
	if client == nil {
		client = newOCIIMDSClient(timeout)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, netip.Addr{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, netip.Addr{}, fmt.Errorf("GCP Metadata 返回非 200 状态码: %d", resp.StatusCode)
	}
	flavorVals := resp.Header.Values(gcpIMDSFlavorHeader)
	if len(flavorVals) != 1 || !strings.EqualFold(strings.TrimSpace(flavorVals[0]), gcpIMDSFlavorValue) {
		return nil, resp.StatusCode, netip.Addr{}, fmt.Errorf("GCP Metadata 缺少合法 %s 响应头", gcpIMDSFlavorHeader)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, ociIMDSMaxBodyBytes+1))
	if readErr != nil {
		return nil, resp.StatusCode, netip.Addr{}, readErr
	}
	if len(body) > ociIMDSMaxBodyBytes {
		return nil, resp.StatusCode, netip.Addr{}, fmt.Errorf("GCP Metadata 响应体超过限制 (%d bytes)", ociIMDSMaxBodyBytes)
	}

	localAddrMu.Lock()
	capturedSource := sourceIP
	localAddrMu.Unlock()
	return body, resp.StatusCode, capturedSource, nil
}

func parsePrimaryGCPNICObservation(rawBody []byte, sourceIP netip.Addr) (net.HardwareAddr, []netip.Addr, error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("GCP Metadata 返回空响应")
	}

	var nics []*gcpNIC
	if err := json.Unmarshal(trimmed, &nics); err != nil {
		return nil, nil, err
	}
	primary, err := selectPrimaryGCPNIC(nics, sourceIP)
	if err != nil {
		return nil, nil, err
	}

	macStr := strings.TrimSpace(primary.MAC)
	if macStr == "" {
		return nil, nil, errors.New("GCP 主网卡缺少 mac")
	}
	mac, err := net.ParseMAC(macStr)
	if err != nil || len(mac) == 0 {
		return nil, nil, fmt.Errorf("GCP 主网卡 mac 非法: %q", primary.MAC)
	}

	if len(primary.IPv6s) > ociMaxAssignedAddrs {
		return nil, nil, fmt.Errorf("GCP 主网卡 ipv6s 数量超出上限: %d", len(primary.IPv6s))
	}

	seen := make(map[netip.Addr]struct{}, len(primary.IPv6s))
	assigned := make([]netip.Addr, 0, len(primary.IPv6s))
	for _, raw := range primary.IPv6s {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, nil, errors.New("GCP 主网卡 ipv6s 包含空地址")
		}
		addr, parseErr := netip.ParseAddr(s)
		if parseErr != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return nil, nil, fmt.Errorf("GCP 主网卡 ipv6s 包含非法 IPv6: %q", raw)
		}
		if !isPublicIPv6(addr) {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		assigned = append(assigned, addr)
	}
	slices.SortFunc(assigned, netip.Addr.Compare)
	return mac, assigned, nil
}

func selectPrimaryGCPNIC(nics []*gcpNIC, sourceIP netip.Addr) (*gcpNIC, error) {
	if len(nics) == 0 {
		return nil, errors.New("GCP Metadata 未包含有效网卡")
	}

	parsedPrivIPs := make([]netip.Addr, len(nics))
	for i, n := range nics {
		if n == nil {
			return nil, errors.New("GCP Metadata 包含空网卡条目")
		}
		if rawMAC := strings.TrimSpace(n.MAC); rawMAC != "" {
			if mac, err := net.ParseMAC(rawMAC); err != nil || len(mac) == 0 {
				return nil, fmt.Errorf("GCP 网卡 mac 非法: %q", n.MAC)
			}
		}
		if rawPriv := strings.TrimSpace(n.IP); rawPriv != "" {
			addr, err := netip.ParseAddr(rawPriv)
			if err != nil {
				return nil, fmt.Errorf("GCP 网卡 ip 非法: %q", n.IP)
			}
			addr = addr.Unmap()
			if !addr.Is4() || addr.IsUnspecified() {
				return nil, fmt.Errorf("GCP 网卡 ip 非有效 IPv4: %q", n.IP)
			}
			parsedPrivIPs[i] = addr
		}
	}

	if len(nics) == 1 {
		return nics[0], nil
	}

	if !sourceIP.IsValid() || !sourceIP.Is4() || sourceIP.IsUnspecified() {
		return nil, errors.New("GCP 多网卡场景缺少有效 Metadata 请求源 IPv4")
	}

	matchedIdx := -1
	matchCount := 0
	for i, privIP := range parsedPrivIPs {
		if privIP.IsValid() && privIP == sourceIP {
			matchedIdx = i
			matchCount++
		}
	}
	if matchCount == 0 {
		return nil, fmt.Errorf("GCP 多网卡场景 Metadata 源 IPv4 %s 未匹配任何网卡 ip", sourceIP)
	}
	if matchCount > 1 {
		return nil, fmt.Errorf("GCP 多网卡场景 Metadata 源 IPv4 %s 匹配到 %d 个网卡", sourceIP, matchCount)
	}
	return nics[matchedIdx], nil
}
