// Copyright (c) 2026 LucX-UI Project.
// Licensed under the PolyForm Noncommercial License 1.0.0.
// LucX-UI Component. Free for personal and educational use.
// Commercial use (including VPN resale) requires explicit written permission from the author.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package service

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestFillProtocolDefaultsMintsTelemtAndWgosocksCreds(t *testing.T) {
	cs := &ClientService{}

	telemt := &model.Client{Email: "tg@x"}
	if err := cs.fillProtocolDefaults(telemt, &model.Inbound{
		Protocol: model.Telemt, Settings: `{"tlsDomain":"telegram.example"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(telemt.Secret, "ee") || !strings.HasSuffix(telemt.Secret, hex.EncodeToString([]byte("telegram.example"))) {
		t.Fatalf("telemt client secret = %q, want FakeTLS secret for telegram.example", telemt.Secret)
	}

	kept := &model.Client{Email: "tg2@x", Secret: "eekept"}
	if err := cs.fillProtocolDefaults(kept, &model.Inbound{Protocol: model.Telemt, Settings: `{"tlsDomain":"telegram.example"}`}); err != nil {
		t.Fatal(err)
	}
	if kept.Secret != "eekept" {
		t.Fatalf("existing telemt secret rotated to %q", kept.Secret)
	}

	wgo := &model.Client{Email: "socks@x"}
	if err := cs.fillProtocolDefaults(wgo, &model.Inbound{Protocol: model.Wgosocks, Settings: `{}`}); err != nil {
		t.Fatal(err)
	}
	if wgo.Login == "" || wgo.Password == "" {
		t.Fatalf("wgosocks client creds login=%q password=%q, want both minted", wgo.Login, wgo.Password)
	}

	prevLogin, prevPassword := wgo.Login, wgo.Password
	if err := cs.fillProtocolDefaults(wgo, &model.Inbound{Protocol: model.Wgosocks, Settings: `{}`}); err != nil {
		t.Fatal(err)
	}
	if wgo.Login != prevLogin || wgo.Password != prevPassword {
		t.Fatal("existing wgosocks login/password must not rotate")
	}
}
