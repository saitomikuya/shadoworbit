package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"snell-panel/internal/protocol"
)

func mustCreateTestNode(t *testing.T, s *Store, name, tokenHash string, innerPort int) *Node {
	t.Helper()
	n := &Node{
		Name:      name,
		TokenHash: tokenHash,
		Enabled:   true,
		PublicIP:  "1.1.1.1",
		SnellConfig: protocol.SnellConfig{
			Enabled:         true,
			Version:         protocol.SnellVersionV5,
			PublicPort:      18443,
			InnerPort:       innerPort,
			PSK:             "old-psk",
			Obfs:            protocol.SnellObfsOff,
			TFO:             true,
			DNSIPPreference: protocol.DNSIPPrefPreferIPv4,
			STLSPassword:    "old-stls",
			STLSSNI:         "old.example.com",
		},
		SSConfig: protocol.SSConfig{
			Enabled: true,
			TCPPort: 28443,
			UDPPort: 28444,
			Cipher:  protocol.CipherAES128GCM,
			IPSK:    "AAAAAAAAAAAAAAAAAAAAAA==",
			STLSSNI: "old-ss.example.com",
			TFO:     true,
		},
	}
	if err := s.CreateNode(context.Background(), n); err != nil {
		t.Fatalf("CreateNode(%s) failed: %v", name, err)
	}
	return n
}

func mustCreateTestUser(t *testing.T, s *Store, username, token string, nodeIDs []int64) *User {
	t.Helper()
	u := &User{
		Username:     username,
		Enabled:      true,
		SubToken:     token,
		SSUPSK16:     "BBBBBBBBBBBBBBBBBBBBBB==",
		SSUPSK32:     "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		STLSPassword: "user-stls-pass",
	}
	if _, err := s.CreateUserWithNodes(context.Background(), u, nodeIDs); err != nil {
		t.Fatalf("CreateUserWithNodes(%s) failed: %v", username, err)
	}
	return u
}

func TestLBGroupCRUDConfigSyncAndAccessUnion(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	n1 := mustCreateTestNode(t, s, "Ali-1", "tok-1", 19001)
	n2 := mustCreateTestNode(t, s, "Ali-2", "tok-2", 19002)
	n3 := mustCreateTestNode(t, s, "Ali-3", "tok-3", 19003)

	u1 := mustCreateTestUser(t, s, "alice", "sub-alice", []int64{n1.ID})
	u2 := mustCreateTestUser(t, s, "bob", "sub-bob", []int64{n2.ID})

	grp := &LBGroup{
		Name:                     "Aliyun-Group",
		RegionTag:                "CN-HK",
		Enabled:                  true,
		SortOrder:                1,
		DNSZoneID:                "zone-1",
		DNSZoneName:              "example.com",
		DNSDomain:                "ALI.EXAMPLE.COM.",
		DNSTTL:                   60,
		Strategy:                 protocol.LBStrategyRemainingBalance,
		SwitchDiffBytes:          10 << 30,
		SwitchCooldownMinutes:    10,
		FailoverThresholdPercent: 90,
		SnellConfig: protocol.SnellConfig{
			Enabled:      true,
			Version:      protocol.SnellVersionV5,
			PublicPort:   38443,
			PSK:          "group-psk",
			Obfs:         protocol.SnellObfsTLS,
			TFO:          false,
			STLSPassword: "group-stls-password",
			STLSSNI:      "gateway.icloud.com",
		},
		SSConfig: protocol.SSConfig{
			Enabled: true,
			TCPPort: 48443,
			UDPPort: 48444,
			Cipher:  protocol.CipherAES128GCM,
			IPSK:    "DDDDDDDDDDDDDDDDDDDDDD==",
			STLSSNI: "swdist.apple.com",
			TFO:     true,
		},
	}

	affected, err := s.CreateLBGroup(ctx, grp, []int64{n1.ID, n2.ID})
	if err != nil {
		t.Fatalf("CreateLBGroup failed: %v", err)
	}
	if len(affected) != 2 || grp.DNSDomain != "ali.example.com" {
		t.Fatalf("unexpected group create output: affected=%v domain=%q", affected, grp.DNSDomain)
	}

	// Verify node configs synced while preserving InnerPort and DNSIPPreference.
	got1, err := s.GetNodeByID(ctx, n1.ID)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := s.GetNodeByID(ctx, n2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got1.SnellConfig.InnerPort != 19001 || got2.SnellConfig.InnerPort != 19002 {
		t.Fatalf("expected inner_port preserved, got %d / %d", got1.SnellConfig.InnerPort, got2.SnellConfig.InnerPort)
	}
	if got1.SnellConfig.DNSIPPreference != protocol.DNSIPPrefPreferIPv4 {
		t.Fatalf("expected dns_ip_preference preserved, got %q", got1.SnellConfig.DNSIPPreference)
	}
	if got1.SnellConfig.PublicPort != 38443 || got2.SnellConfig.PSK != "group-psk" || got2.SSConfig.TCPPort != 48443 {
		t.Fatalf("expected unified group protocol synced, got node1=%+v node2=%+v", got1.SnellConfig, got2.SSConfig)
	}
	if got1.ConfigRevision != 2 || got2.ConfigRevision != 2 {
		t.Fatalf("expected config_revision bumped to 2, got %d / %d", got1.ConfigRevision, got2.ConfigRevision)
	}

	// Verify user_node_access unioned across both nodes.
	u1Nodes, err := s.GetUserNodeIDs(ctx, u1.ID)
	if err != nil {
		t.Fatal(err)
	}
	u2Nodes, err := s.GetUserNodeIDs(ctx, u2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(u1Nodes) != 2 || len(u2Nodes) != 2 {
		t.Fatalf("expected unioned access [n1,n2] for both users, got u1=%v u2=%v", u1Nodes, u2Nodes)
	}

	// Port collision against preserved inner_port is rejected.
	bad := *grp
	bad.ID = 0
	bad.Name = "Other-Group"
	bad.DNSDomain = "other.example.com"
	bad.SnellConfig.PublicPort = 19003
	if _, err := s.CreateLBGroup(ctx, &bad, []int64{n3.ID}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on inner_port collision, got %v", err)
	}

	// Node already in another group returns ErrConflict.
	dup := *grp
	dup.ID = 0
	dup.Name = "Dup-Group"
	dup.DNSDomain = "dup.example.com"
	if _, err := s.CreateLBGroup(ctx, &dup, []int64{n1.ID}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict when node already belongs to another group, got %v", err)
	}

	// Pinning rejects non-member and accepts member.
	if err := s.SetLBGroupPinnedNode(ctx, grp.ID, &n3.ID); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument pinning non-member, got %v", err)
	}
	if err := s.SetLBGroupPinnedNode(ctx, grp.ID, &n1.ID); err != nil {
		t.Fatalf("SetLBGroupPinnedNode failed: %v", err)
	}

	// Removing pinned node on update clears pinned_node_id.
	grp.Members = nil
	if _, err := s.UpdateLBGroup(ctx, grp, []int64{n2.ID, n3.ID}); err != nil {
		t.Fatalf("UpdateLBGroup failed: %v", err)
	}
	reloaded, err := s.GetLBGroupByID(ctx, grp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.PinnedNodeID != nil {
		t.Fatalf("expected pinned_node_id cleared when node removed from group, got %v", *reloaded.PinnedNodeID)
	}
	if len(reloaded.Members) != 2 || reloaded.Members[0].NodeID != n2.ID || reloaded.Members[1].NodeID != n3.ID {
		t.Fatalf("unexpected updated members: %+v", reloaded.Members)
	}

	// ExpandUserNodeIDsForLBGroups expands group access automatically.
	expanded, err := s.ExpandUserNodeIDsForLBGroups(ctx, nil, []int64{n2.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(expanded) != 2 || expanded[0] != n2.ID || expanded[1] != n3.ID {
		t.Fatalf("expected new user group expansion to [%d %d], got %v", n2.ID, n3.ID, expanded)
	}

	// Switch logs prune beyond 100 entries.
	for i := 0; i < 105; i++ {
		if err := s.AppendLBSwitchLog(ctx, &LBSwitchLog{
			GroupID:   grp.ID,
			EventType: "balance_switch",
			Reason:    strings.Repeat("x", 4),
		}); err != nil {
			t.Fatalf("AppendLBSwitchLog(%d) failed: %v", i, err)
		}
	}
	logs, err := s.ListLBSwitchLogs(ctx, grp.ID, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 100 {
		t.Fatalf("expected 100 capped logs, got %d", len(logs))
	}

	// Deleting group keeps member nodes.
	if err := s.DeleteLBGroup(ctx, grp.ID); err != nil {
		t.Fatalf("DeleteLBGroup failed: %v", err)
	}
	if _, err := s.GetNodeByID(ctx, n2.ID); err != nil {
		t.Fatalf("expected member node to remain after deleting group: %v", err)
	}
}

func TestLBGroupDNSUnlockSyncAndMemberNodeBidirectionalSync(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	rg := &DNSRuleGroup{Name: "Streaming", Description: "unlock", Rules: []string{"netflix.com"}}
	if err := s.CreateDNSRuleGroup(ctx, rg); err != nil {
		t.Fatal(err)
	}

	n1 := mustCreateTestNode(t, s, "HK-1", "tok-hk1", 19101)
	n2 := mustCreateTestNode(t, s, "HK-2", "tok-hk2", 19102)
	n1.TrafficLimitBytes = 100 << 30
	n2.TrafficLimitBytes = 200 << 30
	if err := s.UpdateNode(ctx, n1); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateNode(ctx, n2); err != nil {
		t.Fatal(err)
	}

	grp := &LBGroup{
		Name:                     "HK-Cluster",
		Enabled:                  true,
		DNSDomain:                "hk.example.com",
		DNSTTL:                   60,
		Strategy:                 protocol.LBStrategyRemainingBalance,
		SwitchDiffBytes:          10 << 30,
		SwitchCooldownMinutes:    10,
		FailoverThresholdPercent: 90,
		SnellConfig: protocol.SnellConfig{
			Enabled:         true,
			Version:         protocol.SnellVersionV5,
			PublicPort:      38443,
			PSK:             "grp-psk",
			Obfs:            protocol.SnellObfsOff,
			TFO:             true,
			DNSIPPreference: protocol.DNSIPPrefIPv4Only,
			STLSPassword:    "grp-stls",
			STLSSNI:         "gateway.icloud.com",
		},
		SSConfig: protocol.SSConfig{
			Enabled: true,
			TCPPort: 48443,
			UDPPort: 48444,
			Cipher:  protocol.CipherAES128GCM,
			IPSK:    "DDDDDDDDDDDDDDDDDDDDDD==",
			STLSSNI: "swdist.apple.com",
			TFO:     true,
		},
		DNSUnlockEnabled: true,
		DNSUnlockServer:  "8.8.8.8:53",
		DNSRuleGroupID:   &rg.ID,
		DNSExtraRules:    []string{"openai.com", "^claude.ai"},
	}
	if _, err := s.CreateLBGroup(ctx, grp, []int64{n1.ID, n2.ID}); err != nil {
		t.Fatalf("CreateLBGroup failed: %v", err)
	}

	// Both members received DNS unlock + DNSIPPreference while keeping inner_port.
	for _, want := range []struct {
		id        int64
		innerPort int
	}{
		{n1.ID, 19101},
		{n2.ID, 19102},
	} {
		got, err := s.GetNodeByID(ctx, want.id)
		if err != nil {
			t.Fatal(err)
		}
		if !got.DNSUnlockEnabled || got.DNSUnlockServer != "8.8.8.8:53" ||
			got.DNSRuleGroupID == nil || *got.DNSRuleGroupID != rg.ID ||
			len(got.DNSExtraRules) != 2 || got.SnellConfig.DNSIPPreference != protocol.DNSIPPrefIPv4Only ||
			got.SnellConfig.InnerPort != want.innerPort {
			t.Fatalf("unexpected synced node %d: %+v", want.id, got)
		}
	}

	// Updating only node-local fields on n1 should NOT trigger cluster sync.
	n2Before, err := s.GetNodeByID(ctx, n2.ID)
	if err != nil {
		t.Fatal(err)
	}
	localRes, err := s.UpdateNodeTxWithLBSync(ctx, n1.ID, func(existing *Node) (*Node, error) {
		upd := *existing
		upd.Name = "HK-1-Renamed"
		upd.TrafficLimitBytes = 150 << 30
		upd.SnellConfig.InnerPort = 19111
		upd.ConfigRevision = existing.ConfigRevision + 1
		return &upd, nil
	})
	if err != nil {
		t.Fatalf("local-only UpdateNodeTxWithLBSync failed: %v", err)
	}
	if localRes.SyncedLBGroupID != nil || len(localRes.SyncedNodeIDs) != 0 {
		t.Fatalf("expected no LB sync on local-only edit, got %+v", localRes)
	}
	n2AfterLocal, err := s.GetNodeByID(ctx, n2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n2AfterLocal.ConfigRevision != n2Before.ConfigRevision {
		t.Fatalf("expected sibling revision unchanged on local edit, got %d -> %d", n2Before.ConfigRevision, n2AfterLocal.ConfigRevision)
	}

	// Updating shared fields on n1 updates lb_groups and sibling n2, preserving n2's local fields.
	sharedRes, err := s.UpdateNodeTxWithLBSync(ctx, n1.ID, func(existing *Node) (*Node, error) {
		upd := *existing
		upd.SnellConfig.PSK = "updated-shared-psk"
		upd.SnellConfig.DNSIPPreference = protocol.DNSIPPrefAuto
		upd.SSConfig.TCPPort = 58443
		upd.DNSUnlockServer = "9.9.9.9:53"
		upd.DNSExtraRules = []string{"disneyplus.com"}
		upd.ConfigRevision = existing.ConfigRevision + 1
		return &upd, nil
	})
	if err != nil {
		t.Fatalf("shared UpdateNodeTxWithLBSync failed: %v", err)
	}
	if sharedRes.SyncedLBGroupID == nil || *sharedRes.SyncedLBGroupID != grp.ID || len(sharedRes.SyncedNodeIDs) != 2 {
		t.Fatalf("expected LB sync metadata for group %d with 2 nodes, got %+v", grp.ID, sharedRes)
	}

	reloadedGroup, err := s.GetLBGroupByID(ctx, grp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedGroup.SnellConfig.PSK != "updated-shared-psk" ||
		reloadedGroup.SnellConfig.DNSIPPreference != protocol.DNSIPPrefAuto ||
		reloadedGroup.SSConfig.TCPPort != 58443 ||
		reloadedGroup.DNSUnlockServer != "9.9.9.9:53" ||
		len(reloadedGroup.DNSExtraRules) != 1 || reloadedGroup.DNSExtraRules[0] != "disneyplus.com" {
		t.Fatalf("expected lb_group updated with shared config, got %+v", reloadedGroup)
	}

	n2AfterShared, err := s.GetNodeByID(ctx, n2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n2AfterShared.SnellConfig.PSK != "updated-shared-psk" ||
		n2AfterShared.SnellConfig.DNSIPPreference != protocol.DNSIPPrefAuto ||
		n2AfterShared.SSConfig.TCPPort != 58443 ||
		n2AfterShared.DNSUnlockServer != "9.9.9.9:53" ||
		n2AfterShared.ConfigRevision != n2Before.ConfigRevision+1 {
		t.Fatalf("expected sibling n2 synced, got %+v", n2AfterShared)
	}
	if n2AfterShared.Name != "HK-2" || n2AfterShared.SnellConfig.InnerPort != 19102 || n2AfterShared.TrafficLimitBytes != 200<<30 {
		t.Fatalf("expected sibling local fields preserved, got name=%q inner=%d limit=%d", n2AfterShared.Name, n2AfterShared.SnellConfig.InnerPort, n2AfterShared.TrafficLimitBytes)
	}

	// Updating shared port to collide with sibling n2's inner_port rolls back atomically.
	_, err = s.UpdateNodeTxWithLBSync(ctx, n1.ID, func(existing *Node) (*Node, error) {
		upd := *existing
		upd.SnellConfig.PublicPort = 19102
		upd.ConfigRevision = existing.ConfigRevision + 1
		return &upd, nil
	})
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument on sibling inner_port collision, got %v", err)
	}
	n1AfterRollback, err := s.GetNodeByID(ctx, n1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n1AfterRollback.SnellConfig.PublicPort != 38443 {
		t.Fatalf("expected rollback on collision, got public_port=%d", n1AfterRollback.SnellConfig.PublicPort)
	}
}

func TestLBGroupSocks5UnlockSyncAndMemberBidirectionalSync(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	n1 := mustCreateTestNode(t, s, "SG-1", "tok-sg1", 19201)
	n2 := mustCreateTestNode(t, s, "SG-2", "tok-sg2", 19202)

	grp := &LBGroup{
		Name:             "SG-Cluster",
		Enabled:          true,
		DNSDomain:        "sg.example.com",
		DNSTTL:           60,
		Strategy:         protocol.LBStrategyRemainingBalance,
		DNSUnlockEnabled: true,
		DNSUnlockMode:    protocol.UnlockModeSocks5,
		Socks5UnlockConfig: protocol.Socks5UnlockConfig{
			Server:   "10.0.8.8",
			Port:     1080,
			Username: "sg-u",
			Password: "sg-p",
		},
		DNSExtraRules: []string{"netflix.com"},
	}
	if _, err := s.CreateLBGroup(ctx, grp, []int64{n1.ID, n2.ID}); err != nil {
		t.Fatalf("CreateLBGroup: %v", err)
	}

	for _, id := range []int64{n1.ID, n2.ID} {
		got, err := s.GetNodeByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.DNSUnlockMode != protocol.UnlockModeSocks5 ||
			got.Socks5UnlockConfig.Server != "10.0.8.8" ||
			got.Socks5UnlockConfig.Port != 1080 ||
			got.Socks5UnlockConfig.Username != "sg-u" ||
			got.Socks5UnlockConfig.Password != "sg-p" {
			t.Fatalf("member %d did not receive SOCKS5 config: %+v", id, got)
		}
	}

	res, err := s.UpdateNodeTxWithLBSync(ctx, n1.ID, func(existing *Node) (*Node, error) {
		upd := *existing
		upd.Socks5UnlockConfig.Port = 2080
		upd.Socks5UnlockConfig.Password = "sg-p2"
		upd.ConfigRevision = existing.ConfigRevision + 1
		return &upd, nil
	})
	if err != nil {
		t.Fatalf("UpdateNodeTxWithLBSync: %v", err)
	}
	if res.SyncedLBGroupID == nil || len(res.SyncedNodeIDs) != 2 {
		t.Fatalf("expected LB group sync on SOCKS5 change, got %+v", res)
	}

	reloadedGrp, err := s.GetLBGroupByID(ctx, grp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedGrp.Socks5UnlockConfig.Port != 2080 || reloadedGrp.Socks5UnlockConfig.Password != "sg-p2" {
		t.Fatalf("expected LB group updated with new SOCKS5 config, got %+v", reloadedGrp.Socks5UnlockConfig)
	}

	gotN2, err := s.GetNodeByID(ctx, n2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotN2.Socks5UnlockConfig.Port != 2080 || gotN2.Socks5UnlockConfig.Password != "sg-p2" {
		t.Fatalf("expected sibling node updated with new SOCKS5 config, got %+v", gotN2.Socks5UnlockConfig)
	}
}
