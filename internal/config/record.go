package config

import (
	"encoding/json"
	"fmt"
	"strings"
)

// 本文件承接原 cmd/ascan/main.go 的扫描记录辅助逻辑（ROADMAP 4.5 下沉）：
// RecordTargets / RecordJSON 用于扫描记录落库，ValidateInput 用于启动参数校验。

// RecordTargets 生成扫描记录用的目标串（原 scanTargetsForRecord）。
// 优先使用原始输入（RawTargets/RawURLs），否则回退到解析后的目标列表。
func (cfg *ScanConfig) RecordTargets() string {
	if cfg == nil {
		return ""
	}
	if raw := cfg.rawScanTargets(); raw != "" {
		return raw
	}
	var targets []string
	targets = append(targets, cfg.Targets...)
	targets = append(targets, cfg.HostPorts...)
	targets = append(targets, cfg.URLs...)
	if cfg.LocalMode {
		targets = append(targets, "local")
	}
	return strings.Join(targets, ",")
}

func (cfg *ScanConfig) rawScanTargets() string {
	if cfg == nil {
		return ""
	}
	var targets []string
	targets = appendRaw(targets, cfg.RawTargets)
	targets = appendRaw(targets, cfg.RawURLs)
	if cfg.LocalMode {
		targets = append(targets, "local")
	}
	return strings.Join(targets, ",")
}

func appendRaw(items []string, raw string) []string {
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		part = strings.TrimSpace(part)
		if part != "" {
			items = append(items, part)
		}
	}
	return items
}

func rawOrFallback(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		return raw
	}
	return fallback
}

func intsString(items []int) string {
	if len(items) == 0 {
		return ""
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, fmt.Sprint(item))
	}
	return strings.Join(parts, ",")
}

// RecordJSON 生成扫描记录的配置快照（原 scanConfigJSON）。
// extra 中的键会覆盖同名默认键。
func (cfg *ScanConfig) RecordJSON(extra map[string]any) string {
	if cfg == nil {
		return ""
	}
	data := map[string]any{
		"targets":                     rawOrFallback(cfg.RawTargets, strings.Join(cfg.Targets, ",")),
		"profile":                     cfg.Profile,
		"config":                      cfg.ConfigPath,
		"config_warnings":             cfg.ConfigWarnings,
		"config_sources":              cfg.ConfigSources,
		"project_name":                cfg.ProjectName,
		"host_ports":                  cfg.HostPorts,
		"urls":                        rawOrFallback(cfg.RawURLs, strings.Join(cfg.URLs, ",")),
		"ports":                       rawOrFallback(cfg.RawPorts, fmt.Sprint(len(cfg.Ports))+" ports"),
		"exclude_ports":               rawOrFallback(cfg.RawExcludePorts, fmt.Sprint(len(cfg.ExcludePorts))+" ports"),
		"exclude_hosts":               cfg.RawExcludeHosts,
		"target_count":                len(cfg.Targets) + len(cfg.HostPorts) + len(cfg.URLs),
		"port_count":                  len(cfg.Ports),
		"exclude_port_count":          len(cfg.ExcludePorts),
		"threads":                     cfg.Threads,
		"module_threads":              cfg.ModuleThreads,
		"password_count":              len(cfg.Passwords),
		"brute_timeout":               cfg.BruteTimeout.Seconds(),
		"timeout":                     int(cfg.Timeout.Seconds()),
		"global_timeout":              int(cfg.GlobalTimeout.Seconds()),
		"global_timeout_explicit":     cfg.GlobalTimeoutExplicit,
		"fast_alive":                  cfg.FastAlive,
		"fast_alive_ports":            rawOrFallback(cfg.RawFastAlivePorts, intsString(cfg.FastAlivePorts)),
		"disable_ping":                cfg.DisablePing,
		"use_ping":                    cfg.UsePing,
		"fingerprint":                 cfg.EnableFinger,
		"mode":                        cfg.ScanMode,
		"local_mode":                  cfg.LocalMode,
		"exploits":                    strings.Join(cfg.Exploits, ","),
		"no_brute":                    cfg.DisableBrute,
		"no_poc":                      cfg.DisablePoc,
		"nuclei":                      cfg.EnableNuclei,
		"nuclei_path":                 cfg.NucleiPath,
		"nuclei_bin":                  cfg.NucleiBin,
		"nuclei_templates":            cfg.NucleiTemplates,
		"poc_name":                    cfg.PocName,
		"poc_full":                    cfg.PocFull,
		"poc_num":                     cfg.PocNum,
		"proxy":                       cfg.HTTPProxy,
		"socks5":                      cfg.Socks5Proxy,
		"web_timeout":                 int(cfg.WebTimeout.Seconds()),
		"fingerprint_rules":           cfg.FingerprintRules,
		"wappalyzer":                  cfg.EnableWappalyzer,
		"active_fingerprint":          cfg.EnableActiveFingerprint,
		"fingerprint_budget":          cfg.FingerprintRequestBudget,
		"fingerprint_workers":         cfg.FingerprintRequestConcurrency,
		"fingerprint_rate":            cfg.FingerprintRequestRate,
		"enable_webpoc":               cfg.EnableWebPoc,
		"webpoc_level":                cfg.WebPocLevel,
		"webpoc_asset_budget":         cfg.WebPocAssetRequestBudget,
		"webpoc_template_budget":      cfg.WebPocTemplateRequestBudget,
		"webpoc_batch_size":           cfg.WebPocBatchSize,
		"webpoc_error_threshold":      cfg.WebPocErrorThreshold,
		"webpoc_quarantine_threshold": cfg.WebPocQuarantineThreshold,
	}
	for k, v := range extra {
		data[k] = v
	}
	b, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	return string(b)
}

// ResumeTargets 依据扫描记录重建目标列表，并恢复记录中的排除主机规则。
// 记录中的 targets 为原始输入，重新解析时若忽略排除规则会放大恢复后的目标集合。
func ResumeTargets(targets, configJSON string) ([]string, []string) {
	excludeHosts := ""
	if strings.TrimSpace(configJSON) != "" {
		var rec struct {
			ExcludeHosts string `json:"exclude_hosts"`
		}
		if err := json.Unmarshal([]byte(configJSON), &rec); err == nil {
			excludeHosts = rec.ExcludeHosts
		}
	}
	return ParseTargets(targets, "", excludeHosts, "")
}

// ApplyResumeConfig 在恢复扫描时尽量沿用记录中的端口/排除端口配置：
// 仅当当前配置未显式指定（默认端口或为空）时覆盖，显式参数优先。
func ApplyResumeConfig(cfg *ScanConfig, configJSON string) {
	if cfg == nil || strings.TrimSpace(configJSON) == "" {
		return
	}
	var rec struct {
		Ports        string `json:"ports"`
		ExcludePorts string `json:"exclude_ports"`
	}
	if err := json.Unmarshal([]byte(configJSON), &rec); err != nil {
		return
	}
	if cfg.RawPorts == "" || strings.HasPrefix(cfg.RawPorts, "default(") {
		if spec := strings.TrimSpace(rec.Ports); spec != "" && !strings.HasPrefix(spec, "default(") && !strings.HasSuffix(spec, " ports") {
			if ports := ParsePorts(spec); len(ports) > 0 {
				cfg.Ports = ports
				cfg.RawPorts = spec
			}
		}
	}
	if cfg.RawExcludePorts == "" {
		if spec := strings.TrimSpace(rec.ExcludePorts); spec != "" && !strings.HasSuffix(spec, " ports") {
			cfg.ExcludePorts = ParsePorts(spec)
			cfg.RawExcludePorts = spec
		}
	}
}

// ValidateInput 校验扫描模式：主机/URL/本地三种模式必须指定且互斥（原 validateInput）。
func ValidateInput(cfg *ScanConfig) error {
	if cfg == nil {
		return fmt.Errorf("配置为空")
	}
	modes := 0
	if len(cfg.Targets) > 0 || len(cfg.HostPorts) > 0 {
		modes++
	}
	if len(cfg.URLs) > 0 {
		modes++
	}
	if cfg.LocalMode {
		modes++
	}
	if modes == 0 {
		return fmt.Errorf("请指定扫描目标 (-h / -u / -local)")
	}
	if modes > 1 {
		return fmt.Errorf("扫描模式冲突: 主机扫描、URL扫描、本地模式不可同时使用")
	}
	return nil
}
