//go:build windows

package portscan

// newPlatformSynScanEngine Windows 平台使用专门的 SYN 扫描实现。
func newPlatformSynScanEngine() *SynScanEngine {
	return newWindowsSynScanEngine()
}
