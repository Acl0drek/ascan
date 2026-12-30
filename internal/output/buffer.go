package output

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// ResultBuffer 公共的去重缓冲逻辑，供各Writer复用
type ResultBuffer struct {
	mu sync.Mutex

	// 分类缓冲
	HostResults    []*ScanResult
	PortResults    []*ScanResult
	ServiceResults []*ScanResult
	VulnResults    []*ScanResult

	// 去重map
	seenHosts    map[string]struct{}
	seenPorts    map[string]struct{}
	seenServices map[string]int // 存储索引，用于更新更完整的记录
	seenVulns    map[string]struct{}
}

// NewResultBuffer 创建新的结果缓冲
func NewResultBuffer() *ResultBuffer {
	return &ResultBuffer{
		seenHosts:    make(map[string]struct{}, 256),
		seenPorts:    make(map[string]struct{}, 512),
		seenServices: make(map[string]int, 128),
		seenVulns:    make(map[string]struct{}, 64),
	}
}

// Add 添加结果到缓冲（自动去重）
func (b *ResultBuffer) Add(result *ScanResult) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if result == nil {
		return
	}

	key := b.generateKey(result)

	switch result.Type {
	case TypeHost:
		if _, exists := b.seenHosts[key]; !exists {
			b.seenHosts[key] = struct{}{}
			b.HostResults = append(b.HostResults, result)
		}
	case TypePort:
		if _, exists := b.seenPorts[key]; !exists {
			b.seenPorts[key] = struct{}{}
			b.PortResults = append(b.PortResults, result)
		}
	case TypeService:
		if idx, exists := b.seenServices[key]; !exists {
			b.seenServices[key] = len(b.ServiceResults)
			b.ServiceResults = append(b.ServiceResults, result)
		} else {
			// 保留信息更完整的一条作为基记录，仅用另一条补齐缺失字段，
			// 不再双向回填，避免两条结果互相污染 Details。
			old := b.ServiceResults[idx]
			if b.isMoreComplete(result, old) {
				b.mergeDetails(result, old)
				b.ServiceResults[idx] = result
			} else {
				b.mergeDetails(old, result)
			}
		}
	case TypeVuln:
		if _, exists := b.seenVulns[key]; !exists {
			b.seenVulns[key] = struct{}{}
			b.VulnResults = append(b.VulnResults, result)
		}
	}
}

// mergeDetails 用 src 补齐 dst 中缺失的详情字段（不覆盖 dst 已有值）。
func (b *ResultBuffer) mergeDetails(dst, src *ScanResult) {
	if dst == nil || src == nil {
		return
	}
	if len(src.Details) == 0 {
		return
	}
	if dst.Details == nil {
		dst.Details = make(map[string]interface{}, len(src.Details))
	}
	for k, v := range src.Details {
		if _, exists := dst.Details[k]; !exists {
			dst.Details[k] = v
		}
	}
}

// portScopedKey 生成端口级去重键：target:port|protocol（同端口 TCP/UDP 为不同资产）。
func portScopedKey(result *ScanResult) string {
	target := result.Target
	proto := "tcp"
	if result.Details != nil {
		if port, ok := result.Details["port"]; ok {
			target = targetWithPort(result.Target, port)
		}
		if p := outputDetailString(result.Details, "protocol"); p != "" {
			proto = strings.ToLower(p)
		}
	}
	return target + "|" + proto
}

// generateKey 生成结果的唯一键（用于去重）
func (b *ResultBuffer) generateKey(result *ScanResult) string {
	switch result.Type {
	case TypeHost:
		return result.Target
	case TypePort:
		return portScopedKey(result)
	case TypeService:
		return portScopedKey(result)
	case TypeVuln:
		return vulnOutputKey(result)
	default:
		return result.Target + "|" + result.Status
	}
}

func vulnOutputKey(result *ScanResult) string {
	if result == nil {
		return ""
	}
	plugin, vulnID, evidence := "", "", ""
	if result.Details != nil {
		plugin = firstOutputDetailString(result.Details, "plugin", "source", "scanner")
		vulnID = firstOutputDetailString(result.Details, "vuln_id", "id", "template_id", "template-id", "type")
		evidence = firstOutputDetailString(result.Details, "evidence", "detail", "username", "password")
		if evidence == "" {
			if data, err := json.Marshal(result.Details); err == nil {
				evidence = string(data)
			}
		}
	}
	if plugin == "" {
		plugin = result.Status
	}
	if vulnID == "" {
		vulnID = result.Status
	}
	if evidence == "" {
		evidence = result.Status
	}
	sum := sha1.Sum([]byte(evidence))
	return fmt.Sprintf("%s|%s|%s|%s", result.Target, plugin, vulnID, hex.EncodeToString(sum[:]))
}

func firstOutputDetailString(details map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value := outputDetailString(details, key); value != "" {
			return value
		}
	}
	return ""
}

func outputDetailString(details map[string]interface{}, key string) string {
	if details == nil {
		return ""
	}
	switch v := details[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case fmt.Stringer:
		return strings.TrimSpace(v.String())
	default:
		if v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

// isMoreComplete 判断新记录是否比旧记录信息更完整
func (b *ResultBuffer) isMoreComplete(newResult, oldResult *ScanResult) bool {
	return b.CalculateCompleteness(newResult) > b.CalculateCompleteness(oldResult)
}

// CalculateCompleteness 计算记录的信息完整度
func (b *ResultBuffer) CalculateCompleteness(result *ScanResult) int {
	score := 0
	if result.Details == nil {
		return score
	}

	// 有 status 码加分
	if status, ok := result.Details["status"]; ok && status != nil && status != 0 {
		score += 2
	}
	// 有 server 加分
	if server, ok := result.Details["server"].(string); ok && server != "" {
		score += 2
	}
	// 有 title 加分
	if title, ok := result.Details["title"].(string); ok && title != "" {
		score += 1
	}
	// 有指纹加分
	if fps := result.Details["fingerprints"]; fps != nil {
		switch v := fps.(type) {
		case []string:
			if len(v) > 0 {
				score += 3
			}
		case []interface{}:
			if len(v) > 0 {
				score += 3
			}
		}
	}
	// 有 banner 加分
	if banner, ok := result.Details["banner"].(string); ok && banner != "" {
		score += 1
	}

	return score
}

// Summary 获取统计摘要
func (b *ResultBuffer) Summary() (hosts, ports, services, vulns int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.HostResults), len(b.PortResults), len(b.ServiceResults), len(b.VulnResults)
}

// Clear 清空缓冲
func (b *ResultBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.HostResults = nil
	b.PortResults = nil
	b.ServiceResults = nil
	b.VulnResults = nil
	b.seenHosts = make(map[string]struct{})
	b.seenPorts = make(map[string]struct{})
	b.seenServices = make(map[string]int)
	b.seenVulns = make(map[string]struct{})
}
