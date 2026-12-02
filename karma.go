package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
//  OKarma — KARMA / evil-twin behaviour analyzer (offline)
// ============================================================================

type kaResponder struct {
	BSSID     string
	Vendor    string
	SSIDs     map[string]bool // SSIDs this BSSID responded for
	Clients   map[string]bool
	Responses int
}

type kaClient struct {
	MAC        string
	Vendor     string
	Randomized bool
	PNL        map[string]bool // directed SSIDs probed
	Probes     int
}

// kaAP is a beaconing access point observed in the capture (v1.1). Beacons
// carry the real channel + security advertisement, which is what evil-twin and
// WPA3/PMF-downgrade detection compare across BSSIDs sharing one SSID.
type kaAP struct {
	BSSID    string
	Vendor   string
	SSID     string
	Channel  int
	Security string
	WPA3     bool
	MFPCap   bool
	MFPReq   bool
	Beacons  int
}

// secTier ranks an AP's protection so a lower-tier twin of the same SSID reads
// as a downgrade. 3=WPA3/SAE+PMF-req, 2=WPA3/PMF, 1=WPA2, 0=open/WEP.
func (a *kaAP) secTier() int {
	switch {
	case a.WPA3 && a.MFPReq:
		return 3
	case a.WPA3 || a.MFPReq:
		return 2
	case strings.Contains(a.Security, "WPA2") || strings.Contains(a.Security, "WPA"):
		return 1
	default:
		return 0
	}
}

type kaResult struct {
	Target     string
	Responders map[string]*kaResponder
	Clients    map[string]*kaClient
	APs        map[string]*kaAP // v1.1: BSSID -> beaconing AP
	Frames     int
	ProbeReq   int
	ProbeResp  int
	Beacons    int
}

var kaState *kaResult

func kaAnalyzeCap(cf *capFile, target string) *kaResult {
	res := &kaResult{Target: target, Responders: map[string]*kaResponder{}, Clients: map[string]*kaClient{}, APs: map[string]*kaAP{}}
	for _, pkt := range cf.Packets {
		res.Frames++
		data := pkt.Data
		if pkt.LinkType == DLT_RADIOTAP {
			_, data = parseRadiotap(data)
		} else if pkt.LinkType == DLT_PPI && len(data) >= 8 {
			l := int(binary.LittleEndian.Uint16(data[2:4]))
			if l > 0 && l <= len(data) {
				data = data[l:]
			}
		}
		f, err := parseDot11(data)
		if err != nil || f.Type != TypeMgmt {
			continue
		}
		switch f.Subtype {
		case MgmtProbeReq:
			res.ProbeReq++
			cl := kaClientFor(res, f.Addr2)
			cl.Probes++
			ssid := ieSSID(parseIEs(f.Body))
			if ssid != "" && ssid != "<hidden>" {
				cl.PNL[ssid] = true
			}
		case MgmtProbeResp:
			res.ProbeResp++
			bssid := macStr(f.Addr3)
			r := res.Responders[bssid]
			if r == nil {
				b, _ := parseMAC(bssid)
				r = &kaResponder{BSSID: bssid, Vendor: lookupVendor(b), SSIDs: map[string]bool{}, Clients: map[string]bool{}}
				res.Responders[bssid] = r
			}
			r.Responses++
			r.Clients[macStr(f.Addr1)] = true
			ssid, _, _, _ := parseBeaconLike(f)
			if ssid != "" && ssid != "<hidden>" {
				r.SSIDs[ssid] = true
			}
		case MgmtBeacon:
			res.Beacons++
			kaRecordBeacon(res, f)
		}
	}
	kaState = res
	return res
}

// kaRecordBeacon captures a beaconing AP's advertised SSID, channel and
// security (incl. PMF/WPA3) for evil-twin and downgrade comparison (v1.1).
func kaRecordBeacon(res *kaResult, f *dot11Frame) {
	ssid, ch, sec, hidden := parseBeaconLike(f)
	if hidden || ssid == "" {
		return
	}
	bssid := macStr(f.Addr3)
	ap := res.APs[bssid]
	if ap == nil {
		b, _ := parseMAC(bssid)
		ap = &kaAP{BSSID: bssid, Vendor: lookupVendor(b), SSID: ssid, Channel: ch, Security: sec}
		res.APs[bssid] = ap
	}
	ap.Beacons++
	ap.SSID, ap.Channel, ap.Security = ssid, ch, sec
	if len(f.Body) >= 12 {
		if ies := parseIEs(f.Body[12:]); len(ies) > 0 {
			if r := findIE(ies, eidRSN); r != nil {
				ri := parseRSN(r)
				ap.WPA3 = ri.WPA3
				ap.MFPCap = ri.MFPCapable
				ap.MFPReq = ri.MFPRequired
			}
		}
	}
}

// kaBySSID groups beaconing APs by SSID (v1.1 evil-twin / downgrade core).
func kaBySSID(res *kaResult) map[string][]*kaAP {
	groups := map[string][]*kaAP{}
	for _, ap := range res.APs {
		groups[ap.SSID] = append(groups[ap.SSID], ap)
	}
	for _, g := range groups {
		sort.Slice(g, func(i, j int) bool { return g[i].secTier() > g[j].secTier() })
	}
	return groups
}

// kaEvilTwins returns SSIDs advertised by >1 BSSID, each with its AP list.
func kaEvilTwins(res *kaResult) [][]*kaAP {
	var out [][]*kaAP
	groups := kaBySSID(res)
	names := make([]string, 0, len(groups))
	for s := range groups {
		names = append(names, s)
	}
	sort.Strings(names)
	for _, s := range names {
		if len(groups[s]) >= 2 {
			out = append(out, groups[s])
		}
	}
	return out
}

func kaClientFor(res *kaResult, mac []byte) *kaClient {
	m := macStr(mac)
	cl := res.Clients[m]
	if cl == nil {
		cl = &kaClient{MAC: m, Vendor: lookupVendor(mac), PNL: map[string]bool{}, Randomized: macRandomizationClass(mac) == "randomized"}
		res.Clients[m] = cl
	}
	return cl
}

// kaClientExposure scores a client's trackability/evil-twin exposure 0..100.
func kaClientExposure(cl *kaClient) (int, string) {
	score := 0
	score += len(cl.PNL) * 12
	if !cl.Randomized {
		score += 20
	}
	if len(cl.PNL) >= 5 {
		score += 15
	}
	score = clampInt(score, 0, 100)
	grade := gradeFromScore(float64(100 - score))
	return score, grade
}

func kaBuildReport(res *kaResult) *Report {
	rep := newReport(res.Target)
	rep.Summary["Frames"] = strconv.Itoa(res.Frames)
	rep.Summary["Probe Requests"] = strconv.Itoa(res.ProbeReq)
	rep.Summary["Probe Responses"] = strconv.Itoa(res.ProbeResp)
	rep.Summary["Responders"] = strconv.Itoa(len(res.Responders))
	rep.Summary["Clients"] = strconv.Itoa(len(res.Clients))

	for _, r := range kaSortedResponders(res) {
		if len(r.SSIDs) >= 5 {
			rep.add(Finding{
				ID: "OKARMA-KARMA", Title: "KARMA responder (answers many SSIDs)", Severity: SevCritical, Score: 9.0,
				Entity: r.BSSID, Detail: fmt.Sprintf("BSSID %s (vendor %s) sent probe responses for %d distinct SSIDs — it impersonates every network clients ask for (KARMA/MANA).", r.BSSID, r.Vendor, len(r.SSIDs)),
				Remediation: "Clients should disable auto-join of open/known networks; use WPA3/validated 802.1X.",
				MITRE:       []string{"T1557.002", "T1557"},
			})
		} else if len(r.SSIDs) >= 2 {
			rep.add(Finding{
				ID: "OKARMA-MULTI", Title: "BSSID answering multiple SSIDs", Severity: SevHigh, Score: 7.0,
				Entity: r.BSSID, Detail: fmt.Sprintf("BSSID %s responds for %d SSIDs; possible evil-twin behaviour.", r.BSSID, len(r.SSIDs)),
				Remediation: "Verify legitimacy; a single AP normally advertises one SSID set.", MITRE: []string{"T1557.002"},
			})
		}
	}
	highExp := 0
	for _, cl := range res.Clients {
		sc, _ := kaClientExposure(cl)
		if sc >= 50 {
			highExp++
			rep.add(Finding{
				ID: "OKARMA-EXPOSED", Title: "Highly exposed client (large PNL)", Severity: SevMedium, Score: 5.5,
				Entity: cl.MAC, Detail: fmt.Sprintf("Client %s probes %d directed SSIDs (%s); exposure score %d/100 enables KARMA/evil-twin luring.", cl.MAC, len(cl.PNL), strings.Join(kaKeys(cl.PNL), ", "), sc),
				Remediation: "Remove saved open networks; forget hidden SSIDs; enable MAC randomization.",
				MITRE:       []string{"T1557.002", "T1598"},
			})
		}
	}
	rep.Summary["High-exposure Clients"] = strconv.Itoa(highExp)
	rep.Summary["Beaconing APs"] = strconv.Itoa(len(res.APs))

	// v1.1 — evil-twin by duplicate SSID + PMF/WPA3 downgrade.
	twins := 0
	for _, g := range kaEvilTwins(res) {
		twins++
		ssid := g[0].SSID
		best, worst := g[0], g[len(g)-1]
		chans := map[int]bool{}
		for _, ap := range g {
			chans[ap.Channel] = true
		}
		if best.secTier()-worst.secTier() >= 1 {
			rep.add(Finding{
				ID: "OKARMA-DOWNGRADE", Title: "WPA3/PMF downgrade twin", Severity: SevCritical, Score: 9.3,
				Entity: ssid, Detail: fmt.Sprintf("SSID %q is beaconed by %d BSSIDs with mismatched protection: %s advertises %s (PMF-req=%t, WPA3=%t) but %s advertises only %s (PMF-req=%t) — a classic downgrade/evil-twin that lures clients onto the weaker AP.", ssid, len(g), best.BSSID, best.Security, best.MFPReq, best.WPA3, worst.BSSID, worst.Security, worst.MFPReq),
				Remediation: "Enforce PMF-required (802.11w) and WPA3-only on the real SSID; alert on same-SSID BSSIDs offering weaker ciphers.",
				MITRE:       []string{"T1557.002", "T1562"},
			})
		} else {
			rep.add(Finding{
				ID: "OKARMA-TWIN", Title: "Duplicate SSID across BSSIDs", Severity: SevHigh, Score: 6.8,
				Entity: ssid, Detail: fmt.Sprintf("SSID %q is beaconed by %d distinct BSSIDs on channel(s) %s; evil-twin candidate unless this is a known multi-AP/mesh deployment.", ssid, len(g), kaChanList(chans)),
				Remediation: "Inventory authorized BSSIDs per SSID; a rogue BSSID on a different channel is a strong impersonation signal.",
				MITRE:       []string{"T1557.002"},
			})
		}
	}
	rep.Summary["Evil-twin SSIDs"] = strconv.Itoa(twins)
	rep.TextBody = kaTextBody(res)
	return rep
}

func kaChanList(m map[int]bool) string {
	out := []int{}
	for c := range m {
		out = append(out, c)
	}
	sort.Ints(out)
	parts := make([]string, len(out))
	for i, c := range out {
		parts[i] = strconv.Itoa(c)
	}
	return strings.Join(parts, ",")
}

func kaTextBody(res *kaResult) string {
	var sb strings.Builder
	sb.WriteString("RESPONDERS (potential evil-twin / KARMA)\n")
	sb.WriteString(fmt.Sprintf("%-18s %-10s %-7s %s\n", "BSSID", "VENDOR", "SSIDs", "SSID SAMPLES"))
	for _, r := range kaSortedResponders(res) {
		sb.WriteString(fmt.Sprintf("%-18s %-10s %-7d %s\n", r.BSSID, truncStr(r.Vendor, 10), len(r.SSIDs), truncStr(strings.Join(kaKeys(r.SSIDs), ","), 40)))
	}
	sb.WriteString("\nCLIENT EXPOSURE\n")
	for _, cl := range res.Clients {
		sc, g := kaClientExposure(cl)
		rnd := ""
		if cl.Randomized {
			rnd = " [random]"
		}
		sb.WriteString(fmt.Sprintf("  %-18s PNL=%-2d exposure=%-3d grade=%s%s\n", cl.MAC, len(cl.PNL), sc, g, rnd))
	}
	return sb.String()
}

func kaSortedResponders(res *kaResult) []*kaResponder {
	out := []*kaResponder{}
	for _, r := range res.Responders {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i].SSIDs) > len(out[j].SSIDs) })
	return out
}

func kaKeys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- v1.1 exports ----------------------------------------------------------

// kaWatchlist builds a defender watchlist of suspicious BSSIDs (KARMA / multi-
// SSID responders, evil-twins, downgrade twins) with the reason for each.
func kaWatchlist(res *kaResult) [][]string {
	rows := [][]string{}
	seen := map[string]bool{}
	add := func(bssid, vendor, reason string) {
		key := bssid + "|" + reason
		if seen[key] {
			return
		}
		seen[key] = true
		rows = append(rows, []string{bssid, vendor, reason})
	}
	for _, r := range kaSortedResponders(res) {
		switch {
		case len(r.SSIDs) >= 5:
			add(r.BSSID, r.Vendor, fmt.Sprintf("KARMA responder (%d SSIDs)", len(r.SSIDs)))
		case len(r.SSIDs) >= 2:
			add(r.BSSID, r.Vendor, fmt.Sprintf("multi-SSID responder (%d SSIDs)", len(r.SSIDs)))
		}
	}
	for _, g := range kaEvilTwins(res) {
		best, worst := g[0], g[len(g)-1]
		for _, ap := range g {
			reason := fmt.Sprintf("evil-twin of %q", ap.SSID)
			if best.secTier()-worst.secTier() >= 1 && ap.secTier() < best.secTier() {
				reason = fmt.Sprintf("DOWNGRADE twin of %q (%s)", ap.SSID, ap.Security)
			}
			add(ap.BSSID, ap.Vendor, reason)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	return rows
}

func exportWatchlist(res *kaResult, path string) error {
	rows := kaWatchlist(res)
	var sb strings.Builder
	sb.WriteString("# OKarma watchlist — authorized monitoring only\n")
	sb.WriteString("bssid,vendor,reason\n")
	for _, r := range rows {
		sb.WriteString(fmt.Sprintf("%s,%s,%s\n", r[0], r[1], strings.ReplaceAll(r[2], ",", ";")))
	}
	return os.WriteFile(path, []byte(sb.String()), 0o644)
}

// kaProbeMap returns client -> directed SSID pairs (the Preferred Network List
// reconstruction) for the client->SSID map feature.
func kaProbeMap(res *kaResult) [][]string {
	rows := [][]string{}
	macs := make([]string, 0, len(res.Clients))
	for m := range res.Clients {
		macs = append(macs, m)
	}
	sort.Strings(macs)
	for _, m := range macs {
		cl := res.Clients[m]
		for _, s := range kaKeys(cl.PNL) {
			rows = append(rows, []string{m, s})
		}
	}
	return rows
}

func exportProbeMap(res *kaResult, path string) error {
	var sb strings.Builder
	sb.WriteString("client,ssid\n")
	for _, r := range kaProbeMap(res) {
		sb.WriteString(fmt.Sprintf("%s,%s\n", r[0], strings.ReplaceAll(r[1], ",", ";")))
	}
	return os.WriteFile(path, []byte(sb.String()), 0o644)
}

func kaAnalyzePath(path string) (*Report, error) {
	cf, err := loadCapture(path)
	if err != nil {
		return nil, err
	}
	res := kaAnalyzeCap(cf, filepath.Base(path))
	rep := kaBuildReport(res)
	if err := kaMaybeExport(res); err != nil {
		return nil, err
	}
	return rep, nil
}

// kaMaybeExport honors --watchlist/--probemap after any analysis (incl. demo).
func kaMaybeExport(res *kaResult) error {
	if kaFlagWatchlist != "" {
		if err := exportWatchlist(res, kaFlagWatchlist); err != nil {
			return err
		}
		okMsg("Watchlist written to " + kaFlagWatchlist)
	}
	if kaFlagProbemap != "" {
		if err := exportProbeMap(res, kaFlagProbemap); err != nil {
			return err
		}
		okMsg("Probe map written to " + kaFlagProbemap)
	}
	return nil
}

func kaDemoReport() *Report {
	cf, err := parseCaptureBytes(kaSynthCapture())
	if err != nil {
		r := newReport("synthetic-demo")
		r.add(Finding{Title: "demo error", Detail: err.Error(), Severity: SevInfo})
		return r
	}
	res := kaAnalyzeCap(cf, "synthetic-demo")
	rep := kaBuildReport(res)
	if err := kaMaybeExport(res); err != nil {
		errMsg(err.Error())
	}
	return rep
}
