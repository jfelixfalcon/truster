package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"truster/internal/crypto"
	"truster/internal/model"
	"truster/internal/server"
	"truster/internal/store"
)

func TestDNSManagementAPI_EndToEnd(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	signer, err := crypto.LoadOrCreateSigner(filepath.Join(t.TempDir(), "signing.key"))
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	srv := server.New(st, signer, server.Config{
		Version:    "test",
		TLSEnabled: true,
	})
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := ts.Client()
	client.Jar = jar

	doReq := func(method, path string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Unauthenticated requests to DNS API must be rejected
	unauth := doReq(http.MethodGet, "/api/v1/dns/zones", nil)
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauth.StatusCode)
	}
	unauth.Body.Close()

	// Setup admin session
	setupResp := doReq(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if setupResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 setup, got %d", setupResp.StatusCode)
	}
	setupResp.Body.Close()

	// Point BIND9 DNS config to a temp sandbox directory with skip_rndc=true
	bindDir := t.TempDir()
	cfgResp := doReq(http.MethodPut, "/api/v1/dns/config", model.DNSConfig{
		Enabled:           true,
		ServerHost:        "192.168.50.162",
		NamedConfPath:     filepath.Join(bindDir, "named.conf.local"),
		ZonesDir:          filepath.Join(bindDir, "zones"),
		NamedCheckZoneBin: "nonexistent-checkzone",
		NamedCheckConfBin: "nonexistent-checkconf",
		DefaultTTL:        3600,
		DefaultPrimaryNS:  "ns1.emicolabs.com.",
		DefaultAdminEmail: "hostmaster.emicolabs.com.",
		SkipRNDC:          true,
	})
	if cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 updating dns config, got %d", cfgResp.StatusCode)
	}
	cfgResp.Body.Close()

	// Create zone
	zResp := doReq(http.MethodPost, "/api/v1/dns/zones", model.CreateDNSZoneRequest{
		Name:        "emicolabs.com",
		PrimaryNS:   "ns1.emicolabs.com.",
		PrimaryNSIP: "192.168.50.162",
		AdminEmail:  "hostmaster@emicolabs.com",
		DefaultTTL:  3600,
	})
	if zResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating zone, got %d", zResp.StatusCode)
	}
	var createdZone model.DNSZoneDetail
	_ = json.NewDecoder(zResp.Body).Decode(&createdZone)
	zResp.Body.Close()
	if createdZone.Name != "emicolabs.com" || createdZone.RecordCount != 2 {
		t.Fatalf("unexpected created zone: %+v", createdZone)
	}

	// Add A record
	recResp := doReq(http.MethodPost, "/api/v1/dns/zones/emicolabs.com/records", model.DNSRecordInput{
		Name:    "truster",
		Type:    "A",
		TTL:     300,
		Value:   "192.168.50.162",
		Comment: "Truster production",
	})
	if recResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 adding record, got %d", recResp.StatusCode)
	}
	var addOut struct {
		Zone   model.DNSZoneDetail `json:"zone"`
		Record model.DNSRecord     `json:"record"`
	}
	_ = json.NewDecoder(recResp.Body).Decode(&addOut)
	recResp.Body.Close()
	if addOut.Record.ID == "" || addOut.Zone.RecordCount != 3 {
		t.Fatalf("unexpected add record output: %+v", addOut)
	}

	// Update record
	updResp := doReq(http.MethodPut, "/api/v1/dns/zones/emicolabs.com/records/"+addOut.Record.ID, model.DNSRecordInput{
		Name:  "truster",
		Type:  "A",
		TTL:   600,
		Value: "192.168.50.162",
	})
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 updating record, got %d", updResp.StatusCode)
	}
	var updOut struct {
		Zone   model.DNSZoneDetail `json:"zone"`
		Record model.DNSRecord     `json:"record"`
	}
	_ = json.NewDecoder(updResp.Body).Decode(&updOut)
	updResp.Body.Close()

	// Delete record
	delRecResp := doReq(http.MethodDelete, "/api/v1/dns/zones/emicolabs.com/records/"+updOut.Record.ID, nil)
	if delRecResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting record, got %d", delRecResp.StatusCode)
	}
	delRecResp.Body.Close()

	// Update SOA
	newTTL := 1800
	soaResp := doReq(http.MethodPatch, "/api/v1/dns/zones/emicolabs.com", model.UpdateDNSZoneRequest{
		DefaultTTL: &newTTL,
	})
	if soaResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 updating zone SOA, got %d", soaResp.StatusCode)
	}
	var soaZone model.DNSZoneDetail
	_ = json.NewDecoder(soaResp.Body).Decode(&soaZone)
	soaResp.Body.Close()
	if soaZone.DefaultTTL != 1800 {
		t.Fatalf("expected updated TTL 1800, got %d", soaZone.DefaultTTL)
	}

	// Delete zone
	delZoneResp := doReq(http.MethodDelete, "/api/v1/dns/zones/emicolabs.com?delete_file=true", nil)
	if delZoneResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting zone, got %d", delZoneResp.StatusCode)
	}
	delZoneResp.Body.Close()

	// Verify audit trail recorded DNS actions
	auditResp := doReq(http.MethodGet, "/api/v1/audit?limit=20", nil)
	if auditResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 audit, got %d", auditResp.StatusCode)
	}
	var auditOut struct {
		Events []model.AuditEvent `json:"events"`
	}
	_ = json.NewDecoder(auditResp.Body).Decode(&auditOut)
	auditResp.Body.Close()

	seenActions := map[string]bool{}
	for _, ev := range auditOut.Events {
		seenActions[ev.Action] = true
	}
	for _, expected := range []string{"dns.config_updated", "dns.zone_created", "dns.record_created", "dns.record_updated", "dns.record_deleted", "dns.zone_updated", "dns.zone_deleted"} {
		if !seenActions[expected] {
			t.Fatalf("expected audit action %q to be logged, saw %+v", expected, seenActions)
		}
	}
}
