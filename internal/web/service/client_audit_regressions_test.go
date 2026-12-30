package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wirecodec/nodepb"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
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

	// 4) BulkAdjust on share-only csqtt client must update clients.expiry_time and clients.total_gb
	// across repeated adjustments (F-HIGH-2).
	initialExp := csqttRec.ExpiryTime
	if err := db.Model(&model.ClientRecord{}).Where("id = ?", csqttRec.Id).Update("total_gb", int64(1024)).Error; err != nil {
		t.Fatalf("seed csqtt total_gb: %v", err)
	}
	if err := db.Create(&xray.ClientTraffic{InboundId: csqttIb.Id, Email: "csqtt@x", Enable: true, ExpiryTime: initialExp, Total: 1024}).Error; err != nil {
		t.Fatalf("seed csqtt traffic: %v", err)
	}
	const sevenDaysMs = int64(7 * 24 * time.Hour / time.Millisecond)
	adjRes, _, err := (&ClientService{}).BulkAdjust(&InboundService{}, []string{"csqtt@x"}, 7, 512, "", nil, "")
	if err != nil {
		t.Fatalf("BulkAdjust share-only csqtt #1: %v", err)
	}
	if len(adjRes.Skipped) != 0 {
		t.Fatalf("BulkAdjust share-only csqtt #1 unexpectedly skipped: %+v", adjRes.Skipped)
	}
	gotCsqtt := lookupClientRecord(t, "csqtt@x")
	if gotCsqtt.ExpiryTime != initialExp+sevenDaysMs || gotCsqtt.TotalGB != 1536 {
		t.Fatalf("clients row after BulkAdjust #1 = (expiry=%d, total=%d), want (%d, 1536)", gotCsqtt.ExpiryTime, gotCsqtt.TotalGB, initialExp+sevenDaysMs)
	}
	adjRes2, _, err := (&ClientService{}).BulkAdjust(&InboundService{}, []string{"csqtt@x"}, 7, 512, "", nil, "")
	if err != nil || len(adjRes2.Skipped) != 0 {
		t.Fatalf("BulkAdjust share-only csqtt #2 failed: res=%+v err=%v", adjRes2, err)
	}
	gotCsqtt = lookupClientRecord(t, "csqtt@x")
	if gotCsqtt.ExpiryTime != initialExp+2*sevenDaysMs || gotCsqtt.TotalGB != 2048 {
		t.Fatalf("clients row after BulkAdjust #2 = (expiry=%d, total=%d), want (%d, 2048)", gotCsqtt.ExpiryTime, gotCsqtt.TotalGB, initialExp+2*sevenDaysMs)
	}
}

func TestFinalAuditBulkAdjustGroupFencingOnShareOnlyAndLimitHwidRemote(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	mgr := useTestRuntimeManager(t)
	fake := &fakeNodeRuntime{}
	ids := fanoutNodeInbounds(t, mgr, fake, 1, 45430)

	db := database.GetDB()
	var vlessIb model.Inbound
	if err := db.First(&vlessIb, ids[0]).Error; err != nil {
		t.Fatalf("load remote vless inbound: %v", err)
	}
	csqttIb := &model.Inbound{
		UserId:   1,
		NodeID:   vlessIb.NodeID,
		Remark:   "remote-csqtt",
		Enable:   true,
		Port:     45431,
		Protocol: model.Csqtt,
		Tag:      "inbound-remote-csqtt",
		Settings: `{"listenAddr":"0.0.0.0:45431"}`,
	}
	if err := db.Create(csqttIb).Error; err != nil {
		t.Fatalf("create remote csqtt inbound: %v", err)
	}

	exp := time.Now().Add(48 * time.Hour).UnixMilli()
	createPayload := ClientCreatePayload{
		Client: model.Client{
			Email:      "grp-fence@x",
			ID:         "eeeeeeee-1111-2222-3333-444444444444",
			SubID:      "sub-grp-fence",
			Enable:     true,
			Group:      "vip",
			ExpiryTime: exp,
			TotalGB:    1000,
		},
		InboundIds: []int{vlessIb.Id, csqttIb.Id},
		LimitHwid:  2,
	}
	if _, err := (&ClientService{}).Create(&InboundService{}, &createPayload); err != nil {
		t.Fatalf("Create: %v", err)
	}
	rec := lookupClientRecord(t, "grp-fence@x")

	// Freeze group scope while client is in "vip", then move client out of "vip".
	scope := &GroupBulkScope{
		group:                "vip",
		ids:                  map[string]int{rec.Email: rec.Id},
		committedAdjustments: map[string]bool{},
	}
	if err := db.Model(&model.ClientRecord{}).Where("id = ?", rec.Id).Update("group_name", "other").Error; err != nil {
		t.Fatalf("move client out of group: %v", err)
	}

	hwidFour := 4
	plan := map[string]*bulkAdjustEntry{
		rec.Email: {record: &rec, applyExpiry: true, newExpiry: exp + int64(24*time.Hour/time.Millisecond)},
	}
	fake.updateUser.Store(0)
	fake.lastClient.Store(nil)
	resShare := (&ClientService{}).bulkAdjustInboundClients(&InboundService{}, csqttIb.Id, []string{rec.Email}, plan, scope, "", "", &hwidFour)
	if resShare.perEmailSkipped[rec.Email] == "" {
		t.Fatalf("stale group share-only BulkAdjust should skip client, got %+v", resShare)
	}
	if fake.updateUser.Load() != 0 {
		t.Fatalf("stale group share-only BulkAdjust pushed %d UpdateUser calls, want 0", fake.updateUser.Load())
	}

	// LimitHwid-only branch on remote VLESS inbound must also reject stale group before pushing.
	hwidOnlyPlan := map[string]*bulkAdjustEntry{
		rec.Email: {record: &rec},
	}
	resHwid := (&ClientService{}).bulkAdjustInboundClients(&InboundService{}, vlessIb.Id, []string{rec.Email}, hwidOnlyPlan, scope, "", "", &hwidFour)
	if resHwid.perEmailSkipped[rec.Email] == "" {
		t.Fatalf("stale group limitHwid-only BulkAdjust should skip client, got %+v", resHwid)
	}
	if fake.updateUser.Load() != 0 {
		t.Fatalf("stale group limitHwid-only BulkAdjust pushed %d UpdateUser calls, want 0", fake.updateUser.Load())
	}
}

func TestFinalAuditApplyClientFieldByEmailPreservesRemotePolicy(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	mgr := useTestRuntimeManager(t)
	fake := &fakeNodeRuntime{}
	ids := fanoutNodeInbounds(t, mgr, fake, 1, 45440)

	var createPayload ClientCreatePayload
	raw := []byte(`{"client":{"email":"tg-field@x","id":"ffffffff-1111-2222-3333-444444444444","subId":"sub-tg-field","enable":true,"limitHwid":4,"neverLogIps":true},"inboundIds":[` + jsonInt(ids[0]) + `]}`)
	if err := json.Unmarshal(raw, &createPayload); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if _, err := (&ClientService{}).Create(&InboundService{}, &createPayload); err != nil {
		t.Fatalf("Create: %v", err)
	}

	fake.lastClient.Store(nil)
	if _, _, err := (&ClientService{}).SetClientEnableByEmail(&InboundService{}, "tg-field@x", false); err != nil {
		t.Fatalf("SetClientEnableByEmail: %v", err)
	}
	got := fake.lastClient.Load()
	if got == nil {
		t.Fatal("node did not receive UpdateUser from SetClientEnableByEmail")
	}
	if got.LimitHwid != 4 || !got.NeverLogIPs {
		t.Fatalf("node policy after SetClientEnableByEmail = (LimitHwid=%d, NeverLogIPs=%v), want (4, true)", got.LimitHwid, got.NeverLogIPs)
	}
	if rec := lookupClientRecord(t, "tg-field@x"); rec.LimitHwid != 4 || !rec.NeverLogIPs {
		t.Fatalf("master policy after SetClientEnableByEmail = (LimitHwid=%d, NeverLogIPs=%v), want (4, true)", rec.LimitHwid, rec.NeverLogIPs)
	}
}

func TestFinalAuditBulkCreateLimitHwidReconciliationAndPartialFailure(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	mgr := useTestRuntimeManager(t)
	fake := &fakeNodeRuntime{}
	ids := fanoutNodeInbounds(t, mgr, fake, 2, 45450)

	// 1) Go caller setting payload.LimitHwid (Client.LimitHwid==0) on remote single-inbound.
	fake.lastClient.Store(nil)
	res, _, err := (&ClientService{}).BulkCreate(&InboundService{}, []ClientCreatePayload{{
		Client:     model.Client{Email: "bc-a@x", ID: "11111111-aaaa-4111-8111-111111111111", SubID: "sub-bc-a", Enable: true},
		InboundIds: []int{ids[0]},
		LimitHwid:  3,
	}})
	if err != nil || res.Created != 1 {
		t.Fatalf("BulkCreate #1 = (%+v, %v), want created=1", res, err)
	}
	if got := fake.lastClient.Load(); got == nil || got.LimitHwid != 3 {
		t.Fatalf("node AddClient #1 = %+v, want LimitHwid=3", got)
	}
	if rec := lookupClientRecord(t, "bc-a@x"); rec.LimitHwid != 3 {
		t.Fatalf("master LimitHwid #1 = %d, want 3", rec.LimitHwid)
	}

	// 2) Go caller setting Client.LimitHwid=4 with payload.LimitHwid=0.
	fake.lastClient.Store(nil)
	res, _, err = (&ClientService{}).BulkCreate(&InboundService{}, []ClientCreatePayload{{
		Client:     model.Client{Email: "bc-b@x", ID: "22222222-aaaa-4111-8111-222222222222", SubID: "sub-bc-b", Enable: true, LimitHwid: 4},
		InboundIds: []int{ids[0]},
		LimitHwid:  0,
	}})
	if err != nil || res.Created != 1 {
		t.Fatalf("BulkCreate #2 = (%+v, %v), want created=1", res, err)
	}
	if got := fake.lastClient.Load(); got == nil || got.LimitHwid != 4 {
		t.Fatalf("node AddClient #2 = %+v, want LimitHwid=4", got)
	}
	if rec := lookupClientRecord(t, "bc-b@x"); rec.LimitHwid != 4 {
		t.Fatalf("master LimitHwid #2 = %d, want 4", rec.LimitHwid)
	}

	// 3) Multi-inbound BulkCreate success converges LimitHwid=5 on both master and remote nodes.
	fake.updateUser.Store(0)
	fake.lastClient.Store(nil)
	res, _, err = (&ClientService{}).BulkCreate(&InboundService{}, []ClientCreatePayload{{
		Client:     model.Client{Email: "bc-multi@x", ID: "33333333-aaaa-4111-8111-333333333333", SubID: "sub-bc-multi", Enable: true},
		InboundIds: []int{ids[0], ids[1]},
		LimitHwid:  5,
	}})
	if err != nil || res.Created != 1 {
		t.Fatalf("BulkCreate multi = (%+v, %v), want created=1", res, err)
	}
	if rec := lookupClientRecord(t, "bc-multi@x"); rec.LimitHwid != 5 {
		t.Fatalf("master LimitHwid multi = %d, want 5", rec.LimitHwid)
	}
	if got := fake.lastClient.Load(); got == nil || got.LimitHwid != 5 {
		t.Fatalf("node final LimitHwid multi = %+v, want 5", got)
	}

	// 4) Multi-inbound partial failure: 2nd inbound fails (duplicate email inside 2nd inbound)
	// while 1st remote inbound commits -> neither master nor 1st remote node receives LimitHwid=6.
	db := database.GetDB()
	var ib2 model.Inbound
	if err := db.First(&ib2, ids[1]).Error; err != nil {
		t.Fatalf("load ib2: %v", err)
	}
	if err := db.Model(&model.Inbound{}).Where("id = ?", ids[1]).Update("settings", "not-json").Error; err != nil {
		t.Fatalf("corrupt ib2 settings: %v", err)
	}
	fake.addClient.Store(0)
	fake.lastClient.Store(nil)
	res, _, err = (&ClientService{}).BulkCreate(&InboundService{}, []ClientCreatePayload{{
		Client:     model.Client{Email: "bc-part@x", ID: "44444444-aaaa-4111-8111-444444444444", SubID: "sub-bc-part", Enable: true},
		InboundIds: []int{ids[0], ids[1]},
		LimitHwid:  6,
	}})
	if err != nil || res.Created != 0 || len(res.Skipped) != 1 {
		t.Fatalf("BulkCreate partial = (%+v, %v), want created=0 skipped=1", res, err)
	}
	if fake.addClient.Load() == 0 {
		t.Fatal("partial failure fixture did not push AddClient to 1st inbound")
	}
	if rec := lookupClientRecord(t, "bc-part@x"); rec.LimitHwid != 0 {
		t.Fatalf("master LimitHwid after partial failure = %d, want 0", rec.LimitHwid)
	}
	if got := fake.lastClient.Load(); got != nil && got.LimitHwid != 0 {
		t.Fatalf("remote node LimitHwid after partial failure = %d, want 0", got.LimitHwid)
	}
}

func TestFinalAuditRemoteShareOnlyDeliveries(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	mgr := useTestRuntimeManager(t)
	fake := &fakeNodeRuntime{}
	ids := fanoutNodeInbounds(t, mgr, fake, 1, 45460)

	db := database.GetDB()
	var baseIb model.Inbound
	if err := db.First(&baseIb, ids[0]).Error; err != nil {
		t.Fatalf("load base inbound: %v", err)
	}
	csqttIb := &model.Inbound{
		UserId:         1,
		NodeID:         baseIb.NodeID,
		OriginNodeGuid: baseIb.OriginNodeGuid,
		Remark:         "remote-csqtt-deliver",
		Enable:         true,
		Port:           45461,
		Protocol:       model.Csqtt,
		Tag:            "inbound-remote-csqtt-deliver",
		Settings:       `{"listenAddr":"0.0.0.0:45461"}`,
	}
	if err := db.Create(csqttIb).Error; err != nil {
		t.Fatalf("create remote csqtt: %v", err)
	}
	createPayload := ClientCreatePayload{
		Client:     model.Client{Email: "share-rem@x", SubID: "sub-share-rem", Enable: true, NeverLogIPs: true},
		InboundIds: []int{csqttIb.Id},
		LimitHwid:  3,
	}
	if _, err := (&ClientService{}).Create(&InboundService{}, &createPayload); err != nil {
		t.Fatalf("Create share-only remote: %v", err)
	}

	// 1) BulkSetEnable pushes UpdateUser to remote node.
	fake.updateUser.Store(0)
	fake.lastClient.Store(nil)
	if _, _, err := (&ClientService{}).BulkSetEnable(&InboundService{}, []string{"share-rem@x"}, false); err != nil {
		t.Fatalf("BulkSetEnable share-only remote: %v", err)
	}
	if fake.updateUser.Load() == 0 {
		t.Fatal("BulkSetEnable on remote share-only did not push UpdateUser")
	}
	if got := fake.lastClient.Load(); got == nil || got.Enable || got.LimitHwid != 3 || !got.NeverLogIPs {
		t.Fatalf("remote share-only BulkSetEnable pushed %+v, want Enable=false LimitHwid=3 NeverLogIPs=true", got)
	}

	// 2) Update pushes UpdateUser to remote node.
	fake.updateUser.Store(0)
	fake.lastClient.Store(nil)
	if _, err := (&ClientService{}).UpdateByEmailJSON(&InboundService{}, "share-rem@x", []byte(`{"comment":"updated"}`)); err != nil {
		t.Fatalf("UpdateByEmailJSON share-only remote: %v", err)
	}
	if fake.updateUser.Load() == 0 {
		t.Fatal("Update on remote share-only did not push UpdateUser")
	}

	// 3) Detach (fullDelete=false) pushes DeleteUser to remote node.
	fake.deleteUser.Store(0)
	if _, err := (&ClientService{}).DelInboundClientByEmail(&InboundService{}, csqttIb.Id, "share-rem@x", true, false); err != nil {
		t.Fatalf("Detach share-only remote: %v", err)
	}
	if fake.deleteUser.Load() == 0 {
		t.Fatal("Detach on remote share-only did not push DeleteUser")
	}

	// 4) Re-attach and full delete (fullDelete=true) queues pending delete and pushes DeleteClient.
	if _, err := (&ClientService{}).Create(&InboundService{}, &createPayload); err != nil {
		t.Fatalf("Re-attach share-only remote: %v", err)
	}
	fake.deleteClient.Store(0)
	if _, err := (&ClientService{}).DelInboundClientByEmail(&InboundService{}, csqttIb.Id, "share-rem@x", false, true); err != nil {
		t.Fatalf("Full delete share-only remote: %v", err)
	}
	if fake.deleteClient.Load() == 0 {
		t.Fatal("Full delete on remote share-only did not push DeleteClient")
	}
}

func TestFinalAuditBulkSetEnablePreservesNeverLogIPsWhenOmittedFromSettings(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	mgr := useTestRuntimeManager(t)
	fake := &fakeNodeRuntime{}
	ids := fanoutNodeInbounds(t, mgr, fake, 1, 45470)

	db := database.GetDB()
	createPayload := ClientCreatePayload{
		Client:     model.Client{Email: "nlip@x", ID: "55555555-aaaa-4111-8111-555555555555", SubID: "sub-nlip", Enable: true, NeverLogIPs: true},
		InboundIds: []int{ids[0]},
		LimitHwid:  2,
	}
	if _, err := (&ClientService{}).Create(&InboundService{}, &createPayload); err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Strip neverLogIps from inbound settings JSON to simulate real stored inbound JSON.
	var ib model.Inbound
	if err := db.First(&ib, ids[0]).Error; err != nil {
		t.Fatalf("load inbound: %v", err)
	}
	stripped := strings.ReplaceAll(ib.Settings, `"neverLogIps": true,`, "")
	stripped = strings.ReplaceAll(stripped, `"neverLogIps":true,`, "")
	if err := db.Model(&model.Inbound{}).Where("id = ?", ib.Id).Update("settings", stripped).Error; err != nil {
		t.Fatalf("strip neverLogIps from settings: %v", err)
	}

	fake.lastClient.Store(nil)
	if _, _, err := (&ClientService{}).BulkSetEnable(&InboundService{}, []string{"nlip@x"}, false); err != nil {
		t.Fatalf("BulkSetEnable(false): %v", err)
	}
	if rec := lookupClientRecord(t, "nlip@x"); !rec.NeverLogIPs {
		t.Fatal("master clients.never_log_ips was wiped to false by BulkSetEnable")
	}
	if got := fake.lastClient.Load(); got == nil || !got.NeverLogIPs || got.LimitHwid != 2 {
		t.Fatalf("remote node after BulkSetEnable = %+v, want NeverLogIPs=true LimitHwid=2", got)
	}
}

func TestFinalAuditDeferredLimitHwidReconcileAndPartialReadd(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	mgr := useTestRuntimeManager(t)
	fake := &fakeNodeRuntime{}
	ids := fanoutNodeInbounds(t, mgr, fake, 2, 45480)

	db := database.GetDB()
	createPayload := ClientCreatePayload{
		Client:     model.Client{Email: "readd@x", ID: "66666666-aaaa-4111-8111-666666666666", SubID: "sub-readd", Enable: true, NeverLogIPs: true},
		InboundIds: []int{ids[0]},
		LimitHwid:  3,
	}
	if _, err := (&ClientService{}).Create(&InboundService{}, &createPayload); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// 1) overlayNodeClientPolicy carries LimitHwid=3 & NeverLogIPs=true onto reconcile payload,
	// and FromNodeSync SyncInbound updates both non-zero and cleared 0 on the receiver.
	var ib model.Inbound
	if err := db.First(&ib, ids[0]).Error; err != nil {
		t.Fatalf("load inbound: %v", err)
	}
	overlaid := (&InboundService{}).overlayNodeClientPolicy(db, &ib)
	if !strings.Contains(overlaid.Settings, `"limitHwid": 3`) || !strings.Contains(overlaid.Settings, `"neverLogIps": true`) {
		t.Fatalf("overlayNodeClientPolicy did not inject policy: %s", overlaid.Settings)
	}
	// Simulate node receiving authoritative clear (limitHwid=0, neverLogIps=false) via FromNodeSync.
	clearedClients := []model.Client{{
		Email:       "readd@x",
		ID:          "66666666-aaaa-4111-8111-666666666666",
		SubID:       "sub-readd",
		Enable:      true,
		LimitHwid:   0,
		NeverLogIPs: false,
	}}
	if err := (&ClientService{FromNodeSync: true}).SyncInbound(db, ib.Id, clearedClients); err != nil {
		t.Fatalf("FromNodeSync SyncInbound clear: %v", err)
	}
	if rec := lookupClientRecord(t, "readd@x"); rec.LimitHwid != 0 || rec.NeverLogIPs {
		t.Fatalf("FromNodeSync SyncInbound clear failed: LimitHwid=%d NeverLogIPs=%v", rec.LimitHwid, rec.NeverLogIPs)
	}
	// Restore LimitHwid=3 for partial re-add check.
	if err := (&ClientService{}).setClientLimitHwidByEmail("readd@x", 3); err != nil {
		t.Fatalf("restore LimitHwid: %v", err)
	}

	// 2) Partial re-add failure on [ids[0] (already attached? use ids[1] + broken ib3)]:
	// create a broken 3rd inbound so ids[1] commits while ib3 fails.
	brokenIb := &model.Inbound{
		UserId:   1,
		NodeID:   ib.NodeID,
		Remark:   "broken-ib",
		Enable:   true,
		Port:     45489,
		Protocol: model.VLESS,
		Tag:      "inbound-broken-readd",
		Settings: "not-valid-json",
	}
	if err := db.Create(brokenIb).Error; err != nil {
		t.Fatalf("create broken inbound: %v", err)
	}
	fake.lastClient.Store(nil)
	readdPayload := ClientCreatePayload{
		Client:     model.Client{Email: "readd@x", ID: "66666666-aaaa-4111-8111-666666666666", SubID: "sub-readd", Enable: true},
		InboundIds: []int{ids[1], brokenIb.Id},
		LimitHwid:  7,
	}
	if _, err := (&ClientService{}).CreateWithContext(context.Background(), &InboundService{}, &readdPayload); err == nil {
		t.Fatal("partial re-add expected error from broken inbound, got nil")
	}
	if rec := lookupClientRecord(t, "readd@x"); rec.LimitHwid != 3 {
		t.Fatalf("master LimitHwid after partial re-add failure = %d, want 3", rec.LimitHwid)
	}
	// Fake runtime uses direct AddClient (non-*runtime.Remote); also test stampQueuedCreateLimitHwid path directly.
	q := []queuedClientCreate{{client: `{"email":"readd@x","enable":true}`}}
	stampQueuedCreateLimitHwid(q, 3)
	if !strings.Contains(q[0].client, `"limitHwid":3`) {
		t.Fatalf("stampQueuedCreateLimitHwid failed: %s", q[0].client)
	}
}

func TestFinalAuditNeverLogIPsBlocksNodeClientIpsAndForgetCleansThem(t *testing.T) {
	setupBulkDB(t)
	startSerializedWriter(t)
	db := database.GetDB()

	rec := &model.ClientRecord{Email: "private@x", SubID: "sub-priv", Enable: true, NeverLogIPs: false}
	if err := db.Create(rec).Error; err != nil {
		t.Fatalf("create client: %v", err)
	}
	now := time.Now().Unix()
	rawIPs, _ := model.MarshalClientIpEntries([]model.ClientIpEntry{{IP: "203.0.113.10", Timestamp: now}})
	if err := db.Create(&model.InboundClientIps{ClientEmail: "private@x", Ips: rawIPs}).Error; err != nil {
		t.Fatalf("seed inbound_client_ips: %v", err)
	}
	if err := db.Create(&model.NodeClientIp{NodeGuid: "node-guid-1", Email: "private@x", Ips: rawIPs}).Error; err != nil {
		t.Fatalf("seed node_client_ips: %v", err)
	}

	// Enable NeverLogIPs and call ForgetClientIPs -> both flat and node_client_ips must be cleared.
	if err := db.Model(&model.ClientRecord{}).Where("email = ?", "private@x").Update("never_log_ips", true).Error; err != nil {
		t.Fatalf("enable never_log_ips: %v", err)
	}
	resetIPPrivacyCache()
	ForgetClientIPs("private@x")

	var nodeCnt int64
	if err := db.Model(&model.NodeClientIp{}).Where("email = ?", "private@x").Count(&nodeCnt).Error; err != nil {
		t.Fatalf("count node_client_ips: %v", err)
	}
	if nodeCnt != 0 {
		t.Fatalf("ForgetClientIPs left %d rows in node_client_ips, want 0", nodeCnt)
	}

	// Merging new remote node observations must skip NeverLogIPs clients.
	node := &model.Node{
		Name: "priv-node", Scheme: "http", Address: "10.0.0.1", Port: 2053, BasePath: "/",
		ApiToken: "t", Guid: "node-guid-1", Enable: true, Status: "online",
	}
	if err := db.Create(node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	nodeIb := &model.Inbound{
		UserId: 1, Tag: "priv-node-in", Port: 41509, Protocol: model.VLESS,
		NodeID: &node.Id, Settings: `{"clients":[]}`,
	}
	if err := db.Create(nodeIb).Error; err != nil {
		t.Fatalf("create node inbound: %v", err)
	}
	if err := db.Create(&model.ClientInbound{ClientId: rec.Id, InboundId: nodeIb.Id}).Error; err != nil {
		t.Fatalf("link client to node inbound: %v", err)
	}
	inboundSvc := &InboundService{}
	if err := inboundSvc.MergeInboundClientIps([]model.InboundClientIps{{ClientEmail: "private@x", Ips: rawIPs}}); err != nil {
		t.Fatalf("MergeInboundClientIps: %v", err)
	}
	if err := inboundSvc.MergePolledClientIpsByGuid(t.Context(), node, map[string]map[string][]model.ClientIpEntry{
		"node-guid-1": {"private@x": {{IP: "203.0.113.11", Timestamp: now}}},
	}); err != nil {
		t.Fatalf("MergePolledClientIpsByGuid: %v", err)
	}
	if err := db.Model(&model.NodeClientIp{}).Where("email = ?", "private@x").Count(&nodeCnt).Error; err != nil {
		t.Fatalf("count node_client_ips after merge: %v", err)
	}
	if nodeCnt != 0 {
		t.Fatalf("MergePolledClientIpsByGuid stored %d rows for NeverLogIPs client, want 0", nodeCnt)
	}

	// Even if a pre-existing row sits in DB, read APIs must return empty for NeverLogIPs clients.
	if err := db.Create(&model.NodeClientIp{NodeGuid: "node-guid-1", Email: "private@x", Ips: rawIPs}).Error; err != nil {
		t.Fatalf("re-seed node_client_ips: %v", err)
	}
	if err := db.Create(&model.InboundClientIps{ClientEmail: "private@x", Ips: rawIPs}).Error; err != nil {
		t.Fatalf("re-seed inbound_client_ips: %v", err)
	}
	if got, err := inboundSvc.GetClientIpsWithNodes("private@x"); err != nil || len(got) != 0 {
		t.Fatalf("GetClientIpsWithNodes = (%+v, %v), want empty", got, err)
	}
	if got, err := inboundSvc.GetClientIpNodeAttribution("private@x"); err != nil || len(got) != 0 {
		t.Fatalf("GetClientIpNodeAttribution = (%+v, %v), want empty", got, err)
	}
	if got, err := inboundSvc.GetClientIpsByGuid(); err != nil || len(got["node-guid-1"]["private@x"]) != 0 {
		t.Fatalf("GetClientIpsByGuid leaked NeverLogIPs client: %+v, err=%v", got, err)
	}
}

func TestFinalAuditCsqttNormalizeRejectsUnsafeWebPath(t *testing.T) {
	setupBulkDB(t)
	ib := &model.Inbound{
		UserId:   1,
		Remark:   "bad-csqtt",
		Enable:   true,
		Port:     46000,
		Protocol: model.Csqtt,
		Tag:      "inbound-bad-csqtt",
		Settings: `{"listenAddr":"0.0.0.0:46000","webPath":"/bad\npath"}`,
	}
	if err := (&InboundService{}).normalizeLucxSidecarsOnCreate(ib); err == nil {
		t.Fatal("normalizeLucxSidecarsOnCreate must reject unsafe csqtt webPath")
	}
	if err := (&InboundService{}).normalizeLucxSidecarsOnUpdate(ib, ib); err == nil {
		t.Fatal("normalizeLucxSidecarsOnUpdate must reject unsafe csqtt webPath")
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
