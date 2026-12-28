package dnsbind

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"truster/internal/model"
)

func TestParseNamedConfAndRemoveSpan(t *testing.T) {
	dir := t.TempDir()
	incFile := filepath.Join(dir, "extra.conf")
	if err := os.WriteFile(incFile, []byte(`
// Included reverse zone
zone "50.168.192.in-addr.arpa" IN {
    type primary;
    file "`+filepath.Join(dir, "db.50.168.192")+`";
};
`), 0o644); err != nil {
		t.Fatal(err)
	}

	mainConf := filepath.Join(dir, "named.conf.local")
	src := `// Local zones
/* block comment with zone "fake.com" { }; */
zone "emicolabs.com" {
    type master;
    file "` + filepath.Join(dir, "db.emicolabs.com") + `";
    allow-transfer { none; };
};

# include extra
include "` + incFile + `";
`
	if err := os.WriteFile(mainConf, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	decls, err := ParseNamedConf(mainConf)
	if err != nil {
		t.Fatalf("ParseNamedConf failed: %v", err)
	}
	if len(decls) != 2 {
		t.Fatalf("expected 2 zones, got %d: %+v", len(decls), decls)
	}
	if decls[0].Name != "emicolabs.com" || decls[0].Type != "master" {
		t.Fatalf("unexpected first zone: %+v", decls[0])
	}
	if !strings.Contains(decls[0].ConfigOptions, "allow-transfer") {
		t.Fatalf("expected allow-transfer in config options, got %q", decls[0].ConfigOptions)
	}
	if decls[1].Name != "50.168.192.in-addr.arpa" || !IsReverseZone(decls[1].Name) {
		t.Fatalf("unexpected second zone: %+v", decls[1])
	}

	removed := RemoveZoneSpan(src, decls[0].StartOffset, decls[0].EndOffset)
	if strings.Contains(removed, `zone "emicolabs.com"`) {
		t.Fatalf("expected emicolabs.com zone block to be removed, got:\n%s", removed)
	}
	if !strings.Contains(removed, `include "`) {
		t.Fatalf("expected include directive preserved, got:\n%s", removed)
	}
}

func TestParseAndRenderZoneFileRoundTrip(t *testing.T) {
	raw := `; Test zone
$TTL 1h
$ORIGIN emicolabs.com.

@   IN  SOA ns1.emicolabs.com. hostmaster.emicolabs.com. (
            2026122801 ; Serial
            1h         ; Refresh
            15m        ; Retry
            2w         ; Expire
            5m )       ; Minimum

@           IN  NS      ns1.emicolabs.com.
            IN  MX  10  mail.emicolabs.com.
truster     300 IN A    192.168.50.162 ; prod truster
www         IN  CNAME   truster.emicolabs.com.
_dmarc      IN  TXT     "v=DMARC1; p=none"
_https._tcp IN  SRV     10 5 443 truster.emicolabs.com.
@           IN  CAA     0 issue "letsencrypt.org"
`
	pz, err := ParseZoneFile("emicolabs.com", raw)
	if err != nil {
		t.Fatalf("ParseZoneFile failed: %v", err)
	}
	if pz.DefaultTTL != 3600 {
		t.Fatalf("expected default TTL 3600, got %d", pz.DefaultTTL)
	}
	if pz.SOA == nil || pz.SOA.Serial != 2026122801 || pz.SOA.Refresh != 3600 || pz.SOA.Retry != 900 || pz.SOA.Expire != 1209600 || pz.SOA.Minimum != 300 {
		t.Fatalf("unexpected SOA: %+v", pz.SOA)
	}
	if len(pz.Records) != 7 {
		t.Fatalf("expected 7 records, got %d: %+v", len(pz.Records), pz.Records)
	}
	// Check owner inheritance on MX record
	if pz.Records[1].Name != "@" || pz.Records[1].Type != "MX" || pz.Records[1].Priority == nil || *pz.Records[1].Priority != 10 {
		t.Fatalf("unexpected MX record: %+v", pz.Records[1])
	}
	// Check inline comment preserved
	if pz.Records[2].Name != "truster" || pz.Records[2].TTL != 300 || pz.Records[2].Comment != "prod truster" {
		t.Fatalf("unexpected A record: %+v", pz.Records[2])
	}

	rendered := RenderZoneFile("emicolabs.com", pz)
	pz2, err := ParseZoneFile("emicolabs.com", rendered)
	if err != nil {
		t.Fatalf("re-parse rendered zone failed: %v\n%s", err, rendered)
	}
	if len(pz2.Records) != len(pz.Records) {
		t.Fatalf("round-trip record count mismatch: got %d want %d", len(pz2.Records), len(pz.Records))
	}
	for i := range pz.Records {
		if pz.Records[i].ID != pz2.Records[i].ID {
			t.Fatalf("round-trip record[%d] ID mismatch: %+v vs %+v", i, pz.Records[i], pz2.Records[i])
		}
	}
}

func TestBumpSerialAndRawSerial(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	if got := BumpSerial(0, now); got != 2026122801 {
		t.Fatalf("expected 2026122801, got %d", got)
	}
	if got := BumpSerial(2026122801, now); got != 2026122802 {
		t.Fatalf("expected 2026122802, got %d", got)
	}
	if got := BumpSerial(2027010105, now); got != 2027010106 {
		t.Fatalf("expected strictly monotonic 2027010106, got %d", got)
	}

	raw := "@ IN SOA ns1.emicolabs.com. hostmaster.emicolabs.com. (\n  2026122801 ; Serial\n  3600\n  900\n  1209600\n  300 )\n"
	updated, next, ok := BumpRawZoneSerial(raw, now)
	if !ok || next != 2026122802 || !strings.Contains(updated, "2026122802") {
		t.Fatalf("BumpRawZoneSerial failed: ok=%v next=%d updated=%s", ok, next, updated)
	}
}

func TestManagerCRUDZonesRecordsAndAutoPTR(t *testing.T) {
	dir := t.TempDir()
	zonesDir := filepath.Join(dir, "zones")
	confPath := filepath.Join(dir, "named.conf.local")

	cfg := model.DNSConfig{
		Enabled:           true,
		ServerHost:        "192.168.50.162",
		NamedConfPath:     confPath,
		ZonesDir:          zonesDir,
		RNDCBin:           "rndc",
		NamedCheckZoneBin: "nonexistent-checkzone-for-unit-test",
		NamedCheckConfBin: "nonexistent-checkconf-for-unit-test",
		DefaultTTL:        3600,
		DefaultPrimaryNS:  "ns1.emicolabs.com.",
		DefaultAdminEmail: "hostmaster.emicolabs.com.",
		SkipRNDC:          true,
	}

	mgr := NewManager()
	ctx := context.Background()

	// 1. Create forward zone with glue NS IP
	fwd, err := mgr.CreateZone(ctx, cfg, model.CreateDNSZoneRequest{
		Name:        "emicolabs.com",
		PrimaryNS:   "ns1.emicolabs.com.",
		PrimaryNSIP: "192.168.50.162",
		AdminEmail:  "hostmaster@emicolabs.com",
		DefaultTTL:  3600,
	})
	if err != nil {
		t.Fatalf("CreateZone forward failed: %v", err)
	}
	if fwd.RecordCount != 2 { // NS + ns1 glue A
		t.Fatalf("expected 2 initial records (NS + glue A), got %d", fwd.RecordCount)
	}

	// 2. Create matching reverse zone
	rev, err := mgr.CreateZone(ctx, cfg, model.CreateDNSZoneRequest{
		Name:       "50.168.192.in-addr.arpa",
		PrimaryNS:  "ns1.emicolabs.com.",
		AdminEmail: "hostmaster.emicolabs.com.",
		DefaultTTL: 3600,
	})
	if err != nil {
		t.Fatalf("CreateZone reverse failed: %v", err)
	}
	if !rev.Reverse {
		t.Fatalf("expected reverse zone flag true")
	}

	// 3. Add A record with CreatePTR=true
	initialSerial := fwd.SOA.Serial
	fwdAfterAdd, createdRec, ptrNote, err := mgr.AddRecord(ctx, cfg, "emicolabs.com", model.DNSRecordInput{
		Name:      "truster",
		Type:      "A",
		TTL:       300,
		Value:     "192.168.50.162",
		Comment:   "Truster server",
		CreatePTR: true,
	})
	if err != nil {
		t.Fatalf("AddRecord failed: %v", err)
	}
	if fwdAfterAdd.SOA.Serial <= initialSerial {
		t.Fatalf("expected SOA serial increment: before=%d after=%d", initialSerial, fwdAfterAdd.SOA.Serial)
	}
	if !strings.Contains(ptrNote, "Updated PTR 162.50.168.192.in-addr.arpa") {
		t.Fatalf("expected auto-PTR note, got %q", ptrNote)
	}

	// Verify PTR actually written in reverse zone
	revAfter, err := mgr.GetZone(cfg, "50.168.192.in-addr.arpa")
	if err != nil {
		t.Fatal(err)
	}
	foundPTR := false
	for _, r := range revAfter.Records {
		if r.Type == "PTR" && r.Name == "162" && r.Value == "truster.emicolabs.com." {
			foundPTR = true
		}
	}
	if !foundPTR {
		t.Fatalf("expected PTR 162 -> truster.emicolabs.com. in reverse zone, got %+v", revAfter.Records)
	}

	// 4. Reject CNAME conflict on existing A record
	if _, _, _, err := mgr.AddRecord(ctx, cfg, "emicolabs.com", model.DNSRecordInput{
		Name:  "truster",
		Type:  "CNAME",
		Value: "other.emicolabs.com.",
	}); err == nil {
		t.Fatalf("expected CNAME conflict error")
	}

	// 5. Update record
	fwdAfterUpd, updatedRec, err := mgr.UpdateRecord(ctx, cfg, "emicolabs.com", createdRec.ID, model.DNSRecordInput{
		Name:    "truster",
		Type:    "A",
		TTL:     600,
		Value:   "192.168.50.163",
		Comment: "Updated IP",
	})
	if err != nil {
		t.Fatalf("UpdateRecord failed: %v", err)
	}
	if updatedRec.Value != "192.168.50.163" || updatedRec.TTL != 600 || fwdAfterUpd.SOA.Serial <= fwdAfterAdd.SOA.Serial {
		t.Fatalf("unexpected update result: %+v", updatedRec)
	}

	// 6. Delete record
	fwdAfterDel, _, err := mgr.DeleteRecord(ctx, cfg, "emicolabs.com", updatedRec.ID)
	if err != nil {
		t.Fatalf("DeleteRecord failed: %v", err)
	}
	if fwdAfterDel.RecordCount != 2 {
		t.Fatalf("expected 2 records after delete, got %d", fwdAfterDel.RecordCount)
	}

	// 7. Save raw zone file with auto-bump
	prevSerial := fwdAfterDel.SOA.Serial
	rawSaved, err := mgr.SaveRawZone(ctx, cfg, "emicolabs.com", fwdAfterDel.RawContent+"app IN A 192.168.50.170\n", true)
	if err != nil {
		t.Fatalf("SaveRawZone failed: %v", err)
	}
	if rawSaved.SOA.Serial <= prevSerial || rawSaved.RecordCount != 3 {
		t.Fatalf("unexpected SaveRawZone result: serial=%d count=%d", rawSaved.SOA.Serial, rawSaved.RecordCount)
	}

	// 8. Delete zone and file
	if err := mgr.DeleteZone(ctx, cfg, "emicolabs.com", true); err != nil {
		t.Fatalf("DeleteZone failed: %v", err)
	}
	if _, err := os.Stat(fwd.File); !os.IsNotExist(err) {
		t.Fatalf("expected zone file %s to be deleted", fwd.File)
	}
	remaining, err := mgr.ListZones(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].Name != "50.168.192.in-addr.arpa" {
		t.Fatalf("expected only reverse zone remaining, got %+v", remaining)
	}
}
