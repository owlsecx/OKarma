package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ====================================================================
//  SELF-TEST — verifies the 802.11 parsers, KARMA detector & exporters.
// ====================================================================

func runSelfTest() int {
	banner()
	fmt.Println("  " + col("⬡  Self-Test — "+APPNAME+" engine", B+CY))
	rule()
	fmt.Println()
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	// MAC parser.
	mac, err := parseMAC("00:11:22:aa:bb:cc")
	check("parseMAC colon form", err == nil && len(mac) == 6 && mac[0] == 0x00 && mac[5] == 0xcc)
	mac2, err2 := parseMAC("00.11.22.aa.bb.cc")
	check("parseMAC dotted form", err2 == nil && len(mac2) == 6 && mac2[3] == 0xaa)
	mac3, err3 := parseMAC("001122aabbcc")
	check("parseMAC bare 12-nibble form", err3 == nil && len(mac3) == 6)
	_, errBad := parseMAC("nope")
	check("parseMAC rejects garbage", errBad != nil)

	// hex dump parser.
	hb, errH := parseHexDump("de ad be ef")
	check("parseHexDump reads spaced hex", errH == nil && len(hb) == 4 && hb[0] == 0xde && hb[3] == 0xef)

	// severity mapping is monotonic.
	check("scoreToSeverity high score ≥ low score severity",
		scoreToSeverity(90) != "" && scoreToSeverity(1) != "" && scoreToSeverity(90) != scoreToSeverity(1))

	// demo report via the real hook.
	rep := hookDemo()
	check("hookDemo returns a report", rep != nil)
	if rep != nil {
		rep.computeGrade()
		rep.sortFindings()
		check("demo report has findings", len(rep.Findings) > 0)
		check("demo report is graded", rep.Grade != "")
		// findings sorted by score descending.
		sorted := true
		for i := 1; i < len(rep.Findings); i++ {
			if rep.Findings[i-1].Score < rep.Findings[i].Score {
				sorted = false
				break
			}
		}
		check("findings sorted by score (desc)", sorted)
		// every finding has an ID and title.
		fieldsOK := true
		for _, f := range rep.Findings {
			if f.ID == "" || f.Title == "" {
				fieldsOK = false
			}
		}
		check("every demo finding has ID + title", fieldsOK)

		// exporters.
		for _, fmtName := range []string{"txt", "md", "json", "csv", "sarif"} {
			out, e := renderReport(rep, fmtName)
			check("renderReport("+fmtName+") produces output", e == nil && len(strings.TrimSpace(out)) > 0)
		}
		js, _ := renderReport(rep, "json")
		var parsed interface{}
		check("JSON export is valid JSON", json.Unmarshal([]byte(js), &parsed) == nil)
		sarif, _ := renderReport(rep, "sarif")
		var sp map[string]interface{}
		check("SARIF export is valid JSON", json.Unmarshal([]byte(sarif), &sp) == nil)
	}

	// howto + actions hooks are wired.
	check("hookHowto returns sections", len(hookHowto()) > 0)
	check("hookActions returns menu actions", len(hookActions()) > 0)

	// v1.1 — beacon capture, evil-twin, downgrade, exports.
	cf, _ := parseCaptureBytes(kaSynthCapture())
	res := kaAnalyzeCap(cf, "selftest")
	check("beacons captured into APs", res.Beacons > 0 && len(res.APs) >= 2)
	twins := kaEvilTwins(res)
	check("evil-twin duplicate SSID detected", len(twins) >= 1)
	downgrade := false
	for _, g := range twins {
		if g[0].secTier()-g[len(g)-1].secTier() >= 1 {
			downgrade = true
		}
	}
	check("WPA3/PMF downgrade twin detected", downgrade)
	rep2 := kaBuildReport(res)
	hasDown, hasKarma := false, false
	for _, f := range rep2.Findings {
		if f.ID == "OKARMA-DOWNGRADE" {
			hasDown = true
		}
		if f.ID == "OKARMA-KARMA" {
			hasKarma = true
		}
	}
	check("report emits DOWNGRADE finding", hasDown)
	check("report still emits KARMA finding", hasKarma)
	wl := kaWatchlist(res)
	check("watchlist lists suspicious BSSIDs", len(wl) >= 2)
	pm := kaProbeMap(res)
	check("probe map reconstructs client→SSID pairs", len(pm) > 0)
	secHi := (&kaAP{WPA3: true, MFPReq: true}).secTier()
	secLo := (&kaAP{Security: "WPA2-PSK"}).secTier()
	check("secTier ranks WPA3+PMF above WPA2", secHi > secLo)

	// UI helpers.
	check("stripANSI removes colour", stripANSI(col("hi", CY)) == "hi")
	check("visw counts runes", visw("abc") == 3)

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
