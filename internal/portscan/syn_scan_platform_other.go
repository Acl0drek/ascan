//go:build !windows

package portscan

// newPlatformSynScanEngine 非 Windows 平台使用原始套接字实现。
func newPlatformSynScanEngine() *SynScanEngine {
	return newUnixSynScanEngine()
}
