package main

import (
	"flag"
	"fmt"
	"strconv"
	"strings"
)

// standardInteractive drives the menu-based cyan TUI loop.
func standardInteractive() {
	for {
		acts := hookActions()
		labels := make([]string, 0, len(acts)+1)
		for _, a := range acts {
			labels = append(labels, a.label)
		}
		labels = append(labels, "HOW TO USE")
		sel := strings.TrimSpace(menu(TAGLINE, labels))
		if sel == "00" || sel == "0" || sel == "" || strings.EqualFold(sel, "q") || strings.EqualFold(sel, "exit") {
			clear()
			banner()
			okMsg("Session closed. Authorized testing only — stay ethical.")
			return
		}
		if strings.EqualFold(sel, "h") || strings.EqualFold(sel, "help") || sel == "?" {
			renderHowto(hookHowto())
			pause()
			continue
		}
		n, err := strconv.Atoi(sel)
		if err != nil {
			continue
		}
		if n >= 1 && n <= len(acts) {
			clear()
			banner()
			acts[n-1].run()
			pause()
			continue
		}
		if n == len(acts)+1 {
			renderHowto(hookHowto())
			pause()
			continue
		}
	}
}

// ---------------------------------------------------------------------------
//  Interactive helpers shared by tools
// ---------------------------------------------------------------------------

// promptExistingPath asks for a file path and validates it exists.
func promptExistingPath(label string) (string, bool) {
	p := prompt(label)
	p = strings.TrimSpace(p)
	if p == "" {
		warnMsg("No path entered.")
		return "", false
	}
	if !fileExists(p) {
		errMsg("File not found: " + p)
		return "", false
	}
	return p, true
}

// interactiveExport writes lastReport in a chosen format.
func interactiveExport() {
	if lastReport == nil {
		warnMsg("No report yet. Run an analysis or the demo first.")
		return
	}
	sectionHeader("Export Report")
	f := chooseFormat(prompt("format txt|md|json|csv|sarif"))
	out := prompt("output file (blank = screen)")
	writeOrShow(lastReport, f, strings.TrimSpace(out))
}

// showLastReport renders the last report to the TUI.
func showLastReport() {
	if lastReport == nil {
		warnMsg("No report yet. Run an analysis or the demo first.")
		return
	}
	sectionHeader("Last Report — " + lastReport.Target)
	for _, k := range summaryKeys(lastReport.Summary) {
		kvRow(k, lastReport.Summary[k])
	}
	fmt.Println()
	printFindingsTable(lastReport)
	gradeBanner(lastReport)
}

// runDemoInteractive runs the synthetic demo inside the TUI.
func runDemoInteractive() {
	sectionHeader("Synthetic Demo")
	info("Generating self-contained sample data...")
	rep := hookDemo()
	rep.computeGrade()
	rep.sortFindings()
	lastReport = rep
	okMsg("Demo analysis complete.")
	fmt.Println()
	for _, k := range summaryKeys(rep.Summary) {
		kvRow(k, rep.Summary[k])
	}
	fmt.Println()
	printFindingsTable(rep)
	gradeBanner(rep)
}

// analyzeInteractive prompts for a file and runs the tool's analyzer.
func analyzeInteractive() {
	sectionHeader("Analyze Input File")
	p, ok := promptExistingPath("path to capture/log file")
	if !ok {
		return
	}
	info("Analyzing " + p + " ...")
	rep, err := hookAnalyze(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	rep.computeGrade()
	rep.sortFindings()
	lastReport = rep
	okMsg("Analysis complete.")
	fmt.Println()
	for _, k := range summaryKeys(rep.Summary) {
		kvRow(k, rep.Summary[k])
	}
	fmt.Println()
	printFindingsTable(rep)
	gradeBanner(rep)
}

func kaViewTwins() {
	if kaState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	sectionHeader("Evil-Twin / Downgrade Groups")
	twins := kaEvilTwins(kaState)
	if len(twins) == 0 {
		warnMsg("No SSID is beaconed by more than one BSSID.")
		return
	}
	for _, g := range twins {
		best, worst := g[0], g[len(g)-1]
		tag := "evil-twin"
		if best.secTier()-worst.secTier() >= 1 {
			tag = "DOWNGRADE"
		}
		fmt.Println("  " + col(g[0].SSID, B+CY) + col("  ["+tag+"]", YLW))
		rows := [][]string{}
		for _, ap := range g {
			pmf := "no"
			if ap.MFPReq {
				pmf = "req"
			} else if ap.MFPCap {
				pmf = "cap"
			}
			rows = append(rows, []string{ap.BSSID, truncStr(ap.Vendor, 12), strconv.Itoa(ap.Channel), truncStr(ap.Security, 18), pmf})
		}
		table([]string{"BSSID", "VENDOR", "CH", "SECURITY", "PMF"}, rows)
	}
}

func kaViewProbeMap() {
	if kaState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	sectionHeader("Client → SSID Probe Map")
	rows := kaProbeMap(kaState)
	if len(rows) == 0 {
		warnMsg("No directed probe requests observed.")
		return
	}
	table([]string{"CLIENT", "DIRECTED SSID"}, rows)
}

func kaExportWatchlistInteractive() {
	if kaState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	path := prompt("Watchlist output path [watchlist.csv]: ")
	if strings.TrimSpace(path) == "" {
		path = "watchlist.csv"
	}
	if err := exportWatchlist(kaState, path); err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("Wrote %d watchlist row(s) to %s", len(kaWatchlist(kaState)), path))
}

func kaExportProbeMapInteractive() {
	if kaState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	path := prompt("Probe-map output path [probemap.csv]: ")
	if strings.TrimSpace(path) == "" {
		path = "probemap.csv"
	}
	if err := exportProbeMap(kaState, path); err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("Wrote %d client→SSID pair(s) to %s", len(kaProbeMap(kaState)), path))
}

// ---- hooks ----------------------------------------------------------------

func kaViewResponders() {
	if kaState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	sectionHeader("Responders / Evil-Twin Candidates")
	rows := [][]string{}
	for _, r := range kaSortedResponders(kaState) {
		rows = append(rows, []string{r.BSSID, truncStr(r.Vendor, 12), strconv.Itoa(len(r.SSIDs)), strconv.Itoa(len(r.Clients))})
	}
	table([]string{"BSSID", "VENDOR", "SSIDs", "CLIENTS"}, rows)
}

func kaViewClients() {
	if kaState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	sectionHeader("Client Exposure")
	rows := [][]string{}
	for _, cl := range kaState.Clients {
		sc, g := kaClientExposure(cl)
		rnd := "no"
		if cl.Randomized {
			rnd = "yes"
		}
		rows = append(rows, []string{cl.MAC, truncStr(cl.Vendor, 12), strconv.Itoa(len(cl.PNL)), strconv.Itoa(sc), g, rnd})
	}
	table([]string{"CLIENT", "VENDOR", "PNL", "EXPOSURE", "GRADE", "RANDOM"}, rows)
}

var (
	kaFlagWatchlist string
	kaFlagProbemap  string
)

func kaRegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&kaFlagWatchlist, "watchlist", "", "export suspicious-BSSID watchlist CSV")
	fs.StringVar(&kaFlagProbemap, "probemap", "", "export client→SSID probe map CSV")
}

func kaHowto() []howSection {
	return []howSection{
		{"LEGAL & ETHICAL WARNING", legalWarningLines()},
		{"HOW TO USE", []string{
			"OKarma detects KARMA/MANA and evil-twin behaviour and scores client",
			"exposure, entirely from offline captures.",
			"",
			"1. Capture probe requests and responses in monitor mode.",
			"2. Run:  okarma --input capture.pcap",
			"3. Review responders answering many SSIDs (KARMA) and exposed clients.",
			"4. Export:  --format md --output karma.md",
			"5. Demo:  okarma --demo.",
		}},
		{"NAVIGATION", navigationLines([]string{
			"Analyze capture", "Run synthetic demo", "View responders",
			"View client exposure", "View evil-twin / downgrade groups",
			"View client→SSID probe map", "Export watchlist (CSV)",
			"Export probe map (CSV)", "Show last report", "Export report",
		})},
		{"v1.1 FEATURES & FLAGS", []string{
			"- Evil-twin by duplicate SSID: beacons grouped by SSID; >1 BSSID = twin.",
			"- WPA3/PMF downgrade: same SSID offered at a weaker tier flags CRITICAL.",
			"- --watchlist out.csv  export suspicious BSSIDs (bssid,vendor,reason).",
			"- --probemap out.csv   export client→directed-SSID pairs (PNL recon).",
			"- Example:  okarma --input cap.pcap --watchlist wl.csv --probemap pm.csv",
		}},
		{"REQUIREMENTS", []string{
			"- A pcap/pcapng with probe requests/responses and/or beacons.",
			"- Beacons are needed for evil-twin and PMF/WPA3 downgrade detection.",
			"- Offline only; no frames are transmitted.",
		}},
		{"PROTOCOL NOTES", []string{
			"- KARMA: an AP answers ANY directed probe, impersonating all SSIDs.",
			"- A legitimate AP responds only for its own SSID set.",
			"- Evil-twin: same SSID beaconed by an unauthorized BSSID/channel.",
			"- Downgrade: a twin offering WPA2/open where the real AP is WPA3+PMF.",
			"- Client exposure rises with PNL size and non-randomized MAC.",
			"- Mitigations: WPA3, PMF-required (802.11w), validated 802.1X.",
		}},
	}
}

func kaActions() []menuAction {
	return []menuAction{
		{"Analyze capture", analyzeInteractive},
		{"Run synthetic demo", runDemoInteractive},
		{"View responders", kaViewResponders},
		{"View client exposure", kaViewClients},
		{"View evil-twin / downgrade groups", kaViewTwins},
		{"View client→SSID probe map", kaViewProbeMap},
		{"Export watchlist (CSV)", kaExportWatchlistInteractive},
		{"Export probe map (CSV)", kaExportProbeMapInteractive},
		{"Show last report", showLastReport},
		{"Export report", interactiveExport},
	}
}

func init() {
	hookHowto = kaHowto
	hookDemo = kaDemoReport
	hookAnalyze = kaAnalyzePath
	hookActions = kaActions
	hookRegisterFlags = kaRegisterFlags
}
