package link

import (
	"encoding/base64"
	"testing"
)

func TestParseLinkAcceptsUppercaseSchemes(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"UpperCase","add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"tcp","type":"none","tls":"tls"}`
	vmessB64 := base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	ssB64 := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:SecretPassCase"))

	cases := []struct {
		name      string
		raw       string
		wantProto string
	}{
		{name: "VLESS", raw: "VLESS://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#v", wantProto: "vless"},
		{name: "Trojan mixed", raw: "TrOjAn://SecretPass@example.com:443#t", wantProto: "trojan"},
		{name: "VMESS preserves base64 case", raw: "VMESS://" + vmessB64, wantProto: "vmess"},
		{name: "SS preserves base64 case", raw: "SS://" + ssB64 + "@example.com:8388#s", wantProto: "shadowsocks"},
		{name: "HY2", raw: "HY2://AuthPass@example.com:443#h", wantProto: "hysteria"},
		{name: "MASQUE", raw: "MASQUE://example.com:443?security=tls&alpn=h3#m", wantProto: "masque"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseLink(tc.raw)
			if err != nil {
				t.Fatalf("ParseLink(%q) unexpected error: %v", tc.raw, err)
			}
			if got, _ := res.Outbound["protocol"].(string); got != tc.wantProto {
				t.Fatalf("ParseLink(%q) protocol = %q, want %q", tc.raw, got, tc.wantProto)
			}
		})
	}
}
