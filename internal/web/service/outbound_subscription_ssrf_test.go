package service

import "testing"

func TestNamesInternalHostBlocksUnixSocketsAndLegacyIPv4(t *testing.T) {
	t.Parallel()

	blocked := []string{
		"/var/run/docker.sock",
		"/run/postgresql/.s.PGSQL.5432",
		"@service.sock",
		"relative/path.sock",
		"127.1",
		"127.0.1",
		"0177.0.0.1",
		"0x7f.0.0.1",
		"0x7f000001",
		"2130706433",
		"10.1",
		"169.254.43518",
		"0.0.0.0",
		"0177.0.0.1:8080",
	}
	for _, host := range blocked {
		if !namesInternalHost(host) {
			t.Errorf("namesInternalHost(%q) = false, want true", host)
		}
	}

	allowed := []string{
		"vpn.example.com",
		"vpn.example.com:443",
		"8.8.8.8",
		"1.1.1.1:443",
		"[2606:4700:4700::1111]:443",
	}
	for _, host := range allowed {
		if namesInternalHost(host) {
			t.Errorf("namesInternalHost(%q) = true, want false", host)
		}
	}
}
