package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

const BANNER = `
 ██████╗ ██╗  ██╗ █████╗ ██████╗ ███╗   ███╗ █████╗ 
██╔═══██╗██║ ██╔╝██╔══██╗██╔══██╗████╗ ████║██╔══██╗
██║   ██║█████╔╝ ███████║██████╔╝██╔████╔██║███████║
██║   ██║██╔═██╗ ██╔══██║██╔══██╗██║╚██╔╝██║██╔══██║
╚██████╔╝██║  ██╗██║  ██║██║  ██║██║ ╚═╝ ██║██║  ██║
 ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝
`

// ---- OWL UI KIT (cyan "owl" house style) — stdlib only. Shared across the suite ----
const (
	R   = "\033[91m"
	GRN = "\033[92m"
	YLW = "\033[93m"
	CY  = "\033[96m"
	W   = "\033[97m"
	B   = "\033[1m"
	X   = "\033[0m"
	MG  = "\033[95m"
	DIM = "\033[2m"
	OR  = "\033[38;5;208m"
	GY  = "\033[90m"
	DR  = "\033[96m" // legacy frame alias → cyan
)

var noColor = os.Getenv("NO_COLOR") != "" || !isatty()

func isatty() bool { fi, _ := os.Stdout.Stat(); return (fi.Mode() & os.ModeCharDevice) != 0 }

func col(s string, c ...string) string {
	if noColor {
		return s
	}
	return strings.Join(c, "") + s + X
}

func clear() {
	if !noColor {
		fmt.Print("\033[H\033[2J")
	}
}

func line(w int) { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func rule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func okMsg(s string) { fmt.Println("  " + col("[✔] ", GRN+B) + col(s, W)) }

func errMsg(s string) { fmt.Println("  " + col("[✘] ", B, R) + col(s, R)) }

func warnMsg(s string) { fmt.Println("  " + col("[!] ", OR+B) + col(s, YLW)) }

func info(s string) { fmt.Println("  " + col("[*] ", CY) + col(s, DIM+W)) }

func banner() {
	fmt.Println(col(BANNER, CY))
	fmt.Println("  " + col(SUITE+"  ", B+MG) + col("v"+VERSION, YLW) + col("   ·   MITRE "+MITRE, DIM))
	fmt.Println("  " + col(SUBLINE, W))
	fmt.Println()
	fmt.Println("  " + col("Developer : ", DIM) + col(AUTHOR, CY) +
		col("   |   Website : ", DIM) + col(WEBSITE, CY))
	rule()
	fmt.Println()
}

func prompt(label string) string {
	fmt.Print("  " + col("[»] ", YLW) + col(label+": ", W))
	s, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && s == "" {
		fmt.Println()
		os.Exit(0)
	}
	return strings.TrimSpace(s)
}

func pause() {
	fmt.Print(col("\n  [↩] Press Enter to continue...", YLW))
	bufio.NewReader(os.Stdin).ReadString('\n')
}

func menu(title string, items []string) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Printf("  %s  %s\n", col(fmt.Sprintf("[%d]", i+1), CY+B), col(it, W))
	}
	fmt.Println()
	fmt.Println("  " + col("[H]", YLW+B) + "  " + col("Help & Usage", W) + col("  — how to use, options, CLI flags & examples", DIM))
	fmt.Println("  " + col("[0]", R+B) + "  " + col("Exit", W))
	fmt.Println()
	rule()
	return prompt("Select option")
}

func pad(s string, n int) string {
	if visw(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-visw(s))
}

func stripANSI(s string) string {
	out := []rune{}
	esc := false
	for _, r := range s {
		if r == '\033' {
			esc = true
			continue
		}
		if esc {
			if r == 'm' {
				esc = false
			}
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

func visw(s string) int { return len([]rune(stripANSI(s))) }

func table(headers []string, rows [][]string) {
	w := make([]int, len(headers))
	for i, h := range headers {
		w[i] = visw(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) && visw(c) > w[i] {
				w[i] = visw(c)
			}
		}
	}
	var hb strings.Builder
	for i, h := range headers {
		hb.WriteString(col(pad(h, w[i]), B+CY))
		if i < len(headers)-1 {
			hb.WriteString(col(" │ ", DIM))
		}
	}
	fmt.Println("  " + hb.String())
	seg := make([]string, len(w))
	for i := range w {
		seg[i] = strings.Repeat("─", w[i])
	}
	fmt.Println("  " + col(strings.Join(seg, "─┼─"), DIM))
	for _, r := range rows {
		var rb strings.Builder
		for i := range headers {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			rb.WriteString(col(pad(v, w[i]), W))
			if i < len(headers)-1 {
				rb.WriteString(col(" │ ", DIM))
			}
		}
		fmt.Println("  " + rb.String())
	}
}

// ============================================================================
//  OWL shared core — formatting, grading, numeric + byte helpers
// ============================================================================

var startedAt = time.Now()

func appVersion() string { return VERSION }

// sectionHeader prints a colored section heading used by help/howto/report views.
func sectionHeader(s string) {
	fmt.Println()
	fmt.Println("  " + col("⬡  "+s, CY+B))
	line(64)
}

func subHeader(s string) { fmt.Println("  " + col("» "+s, CY+B)) }

func kvRow(k, v string) {
	fmt.Println("  " + col(pad(k, 22), GY) + col(v, W))
}

func bullet(s string) { fmt.Println("   " + col("•", CY) + " " + col(s, W)) }

func numbered(i int, s string) {
	fmt.Println("   " + col(fmt.Sprintf("%2d.", i), CY+B) + " " + col(s, W))
}

// hr draws a plain separator (no ANSI) for exported text reports.
func hr(w int) string { return strings.Repeat("-", w) }
