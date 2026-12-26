package service

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wirecodec/nodepb"
)

func TestRemoteNodeLimitHwidPreservedAcrossJSONAndBulkOps(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	mgr := useTestRuntimeManager(t)
	fake := &fakeNodeRuntime{}
	ids := fanoutNodeInbounds(t, mgr, fake, 1, 45410)

	const uuid = "dddddddd-1111-2222-3333-444444444444"
	var createPayload ClientCreatePayload
	rawCreate := []byte(`{"client":{"email":"hwid-json@x","id":"` + uuid + `","subId":"sub-hwid-json","enable":true,"limitHwid":3,"neverLogIps":true},"inboundIds":[` + jsonInt(ids[0]) + `]}`)
	if err := json.Unmarshal(rawCreate, &createPayload); err != nil {
		t.Fatalf("Unmarshal ClientCreatePayload: %v", err)
	}
	if _, err := (&ClientService{}).Create(&InboundService{}, &createPayload); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if rec := lookupClientRecord(t, "hwid-json@x"); rec.LimitHwid != 3 {
		t.Fatalf("created DB LimitHwid = %d, want 3", rec.LimitHwid)
	}

	// 1) Partial JSON edit omitting limitHwid must preserve LimitHwid=3 on the node.
	fake.lastClient.Store(nil)
	if _, err := (&ClientService{}).UpdateByEmailJSON(&InboundService{}, "hwid-json@x", []byte(`{"comment":"vip"}`)); err != nil {
		t.Fatalf("UpdateByEmailJSON comment: %v", err)
	}
	got := fake.lastClient.Load()
	if got == nil {
		t.Fatal("node did not receive UpdateUser after comment edit")
	}
	if got.LimitHwid != 3 {
		t.Fatalf("node LimitHwid after comment-only edit = %d, want 3", got.LimitHwid)
	}
	if !got.NeverLogIPs {
		t.Fatal("node NeverLogIPs after comment-only edit = false, want true")
	}

	// 2) BulkSetEnable on remote node must preserve both LimitHwid and NeverLogIPs.
	fake.lastClient.Store(nil)
	if _, _, err := (&ClientService{}).BulkSetEnable(&InboundService{}, []string{"hwid-json@x"}, false); err != nil {
		t.Fatalf("BulkSetEnable(false): %v", err)
	}
	got = fake.lastClient.Load()
	if got == nil {
		t.Fatal("node did not receive UpdateUser after BulkSetEnable")
	}
	if got.LimitHwid != 3 || !got.NeverLogIPs {
		t.Fatalf("node policy after BulkSetEnable = (LimitHwid=%d, NeverLogIPs=%v), want (3, true)", got.LimitHwid, got.NeverLogIPs)
	}

	// 3) LimitHwid-only JSON edit (settings JSON unchanged) must still push to node.
	fake.lastClient.Store(nil)
	if _, err := (&ClientService{}).UpdateByEmailJSON(&InboundService{}, "hwid-json@x", []byte(`{"limitHwid":5}`)); err != nil {
		t.Fatalf("UpdateByEmailJSON limitHwid=5: %v", err)
	}
	got = fake.lastClient.Load()
	if got == nil || got.LimitHwid != 5 {
		t.Fatalf("node after limitHwid=5 edit = %+v, want LimitHwid=5", got)
	}

	// 4) Explicit zero clears LimitHwid on both master and remote node.
	fake.lastClient.Store(nil)
	if _, err := (&ClientService{}).UpdateByEmailJSON(&InboundService{}, "hwid-json@x", []byte(`{"limitHwid":0}`)); err != nil {
		t.Fatalf("UpdateByEmailJSON limitHwid=0: %v", err)
	}
	if rec := lookupClientRecord(t, "hwid-json@x"); rec.LimitHwid != 0 {
		t.Fatalf("master LimitHwid after clear = %d, want 0", rec.LimitHwid)
	}
	got = fake.lastClient.Load()
	if got == nil || got.LimitHwid != 0 {
		t.Fatalf("node after limitHwid=0 clear = %+v, want LimitHwid=0", got)
	}

	// 5) LimitHwid-only BulkAdjust pushes the new HWID limit to remote node.
	fake.lastClient.Store(nil)
	hwidSix := 6
	if _, _, err := (&ClientService{}).BulkAdjust(&InboundService{}, []string{"hwid-json@x"}, 0, 0, "", &hwidSix, ""); err != nil {
		t.Fatalf("BulkAdjust(limitHwid=6): %v", err)
	}
	if rec := lookupClientRecord(t, "hwid-json@x"); rec.LimitHwid != 6 {
		t.Fatalf("master LimitHwid after BulkAdjust = %d, want 6", rec.LimitHwid)
	}
	got = fake.lastClient.Load()
	if got == nil || got.LimitHwid != 6 {
		t.Fatalf("node after BulkAdjust(limitHwid=6) = %+v, want LimitHwid=6", got)
	}
}

func TestWgosocksAndTelemtClientUpdatesAndBulkOps(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)

	db := database.GetDB()
	wgoIb := &model.Inbound{
		UserId:   1,
		Remark:   "wgo-test",
		Enable:   true,
		Port:     45421,
		Protocol: model.Wgosocks,
		Tag:      "inbound-wgo-test",
		Settings: `{"key":"secret","masking":"none","idleTimeout":60,"maxClients":16,"clients":[{"email":"wgo@x","login":"phobos-login","password":"pw1"}]}`,
	}
	if err := db.Create(wgoIb).Error; err != nil {
		t.Fatalf("create wgosocks inbound: %v", err)
	}
	telemtIb := &model.Inbound{
		UserId:   1,
		Remark:   "telemt-test",
		Enable:   true,
		Port:     45422,
		Protocol: model.Telemt,
		Tag:      "inbound-telemt-test",
		Settings: `{"clients":[{"email":"telemt@x","secret":"0123456789abcdef0123456789abcdef","enable":true}]}`,
	}
	if err := db.Create(telemtIb).Error; err != nil {
		t.Fatalf("create telemt inbound: %v", err)
	}
	csqttIb := &model.Inbound{
		UserId:   1,
		Remark:   "csqtt-test",
		Enable:   true,
		Port:     45423,
		Protocol: model.Csqtt,
		Tag:      "inbound-csqtt-test",
		Settings: `{"listenAddr":"0.0.0.0:45423"}`,
	}
	if err := db.Create(csqttIb).Error; err != nil {
		t.Fatalf("create csqtt inbound: %v", err)
	}

	// Seed client records + mappings.
	wgoRec := &model.ClientRecord{Email: "wgo@x", Password: "pw1", SubID: "sub-wgo", Enable: true}
	telemtRec := &model.ClientRecord{Email: "telemt@x", Secret: "0123456789abcdef0123456789abcdef", SubID: "sub-telemt", Enable: true}
	csqttRec := &model.ClientRecord{
		Email:      "csqtt@x",
		SubID:      "sub-csqtt",
		Enable:     true,
		ExpiryTime: time.Now().Add(48 * time.Hour).UnixMilli(),
	}
	for _, rec := range []*model.ClientRecord{wgoRec, telemtRec, csqttRec} {
		if err := db.Create(rec).Error; err != nil {
			t.Fatalf("create record %s: %v", rec.Email, err)
		}
	}
	for _, link := range []model.ClientInbound{
		{ClientId: wgoRec.Id, InboundId: wgoIb.Id},
		{ClientId: telemtRec.Id, InboundId: telemtIb.Id},
		{ClientId: csqttRec.Id, InboundId: csqttIb.Id},
	} {
		if err := db.Create(&link).Error; err != nil {
			t.Fatalf("create link: %v", err)
		}
	}

	// 1) Updating telemt-only client without UUID must succeed.
	if _, err := (&ClientService{}).UpdateByEmailJSON(&InboundService{}, "telemt@x", []byte(`{"comment":"ok"}`)); err != nil {
		t.Fatalf("UpdateByEmailJSON telemt: %v", err)
	}

	// 2) Updating wgosocks-only client without UUID must succeed and preserve RFC 1929 login.
	if _, err := (&ClientService{}).UpdateByEmailJSON(&InboundService{}, "wgo@x", []byte(`{"comment":"ok"}`)); err != nil {
		t.Fatalf("UpdateByEmailJSON wgosocks: %v", err)
	}
	var reloadedWgo model.Inbound
	if err := db.First(&reloadedWgo, wgoIb.Id).Error; err != nil {
		t.Fatalf("reload wgosocks inbound: %v", err)
	}
	var parsedWgo struct {
		Clients []struct {
			Email string `json:"email"`
			Login string `json:"login"`
		} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(reloadedWgo.Settings), &parsedWgo); err != nil {
		t.Fatalf("unmarshal wgosocks settings: %v", err)
	}
	if len(parsedWgo.Clients) != 1 || parsedWgo.Clients[0].Login != "phobos-login" {
		t.Fatalf("wgosocks login lost after update: %+v", parsedWgo.Clients)
	}

	// 3) BulkSetEnable(false) on wgosocks client with omitted enable must disable it.
	if err := db.Model(&model.Inbound{}).Where("id = ?", wgoIb.Id).
		Update("settings", `{"key":"secret","masking":"none","idleTimeout":60,"maxClients":16,"clients":[{"email":"wgo@x","login":"phobos-login","password":"pw1"}]}`).Error; err != nil {
		t.Fatalf("reset wgosocks omitted enable: %v", err)
	}
	if _, _, err := (&ClientService{}).BulkSetEnable(&InboundService{}, []string{"wgo@x"}, false); err != nil {
		t.Fatalf("BulkSetEnable(false) wgosocks: %v", err)
	}
	if err := db.First(&reloadedWgo, wgoIb.Id).Error; err != nil {
		t.Fatalf("reload wgosocks after BulkSetEnable: %v", err)
	}
	var wgoAfter struct {
		Clients []struct {
			Enable *bool `json:"enable"`
		} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(reloadedWgo.Settings), &wgoAfter); err != nil {
		t.Fatalf("unmarshal wgosocks after BulkSetEnable: %v", err)
	}
	if len(wgoAfter.Clients) != 1 || wgoAfter.Clients[0].Enable == nil || *wgoAfter.Clients[0].Enable {
		t.Fatalf("wgosocks omitted-enable client was not disabled by BulkSetEnable: %s", reloadedWgo.Settings)
	}

	// 4) BulkAdjust on share-only csqtt client must not fail with "Client Not Found In Inbound".
	adjRes, _, err := (&ClientService{}).BulkAdjust(&InboundService{}, []string{"csqtt@x"}, 7, 0, "", nil, "")
	if err != nil {
		t.Fatalf("BulkAdjust share-only csqtt: %v", err)
	}
	if len(adjRes.Skipped) != 0 {
		t.Fatalf("BulkAdjust share-only csqtt unexpectedly skipped: %+v", adjRes.Skipped)
	}
}

func TestInboundConfigPushBalancerOnlyUsesHighForkTag(t *testing.T) {
	desc := (&nodepb.InboundConfigPushRequest{}).ProtoReflect().Descriptor()
	field := desc.Fields().ByName("balancer_only")
	if field == nil {
		t.Fatal("InboundConfigPushRequest.balancer_only field missing")
	}
	if got := field.Number(); got != 501 {
		t.Fatalf("InboundConfigPushRequest.balancer_only wire tag = %d, want 501", got)
	}
}

func jsonInt(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}
