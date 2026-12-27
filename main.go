// OKarma — Evil-Twin/KARMA Analyzer
// Author  : khaled.s.haddad
// Website : owlsec.org
// Language: Go (stdlib only, static, CGO disabled)
// OWL Security Tools — Batch 3 (Wireless). Authorized testing only.
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const APPNAME = "OKarma"

const SUITE = "Owl Wireless Suite"

const TAGLINE = "Evil-Twin/KARMA Analyzer"

const SUBLINE = "Beacons · Probe responses · KARMA · RSN/WPA · EAPOL · Rogue-AP detection"

const VERSION = "2.0.0"

const CATEGORY = "OWireless"

const MITRE = "T1557.002, T1557, T1598"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ensure helpers are considered used even by lean tools.
var _ = errors.New

var _ = math.Sqrt

var _ = hex.EncodeToString

var _ = sort.Ints

var _ = filepath.Base

var _ = bufio.NewReader

// ============================================================================
//  Tool contract hooks + unified main/CLI/interactive engine
// ============================================================================

// Each tool wires these in its init(). The engine below is identical across the
// batch; the domain depth lives in each tool's hook implementations.
var (
	hookHowto         func() []howSection
	hookDemo          func() *Report
	hookAnalyze       func(path string) (*Report, error)
	hookActions       func() []menuAction
	hookRegisterFlags func(*flag.FlagSet)
	hookUsageExtra    func()
)

type menuAction struct {
	label string
	run   func()
}

// lastReport is the most recent analysis result, shared across menu actions.
var lastReport *Report

// common CLI flags
var (
	flagInput   string
	flagFormat  string
	flagOutput  string
	flagNoColor bool
)

func printUsage() {
	if !noColor {
		banner()
	} else {
		fmt.Printf("%s — %s\n", APPNAME, TAGLINE)
		fmt.Println("Author: khaled.s.haddad | owlsec.org")
	}
	fmt.Println()
	fmt.Println(col("USAGE", CY+B))
	fmt.Printf("  %s [flags]\n", strings.ToLower(APPNAME))
	fmt.Printf("  %s                 # launch interactive cyan TUI\n", strings.ToLower(APPNAME))
	fmt.Printf("  %s --input FILE    # analyze a capture/log and print a report\n", strings.ToLower(APPNAME))
	fmt.Printf("  %s --demo          # run a self-contained synthetic demo\n", strings.ToLower(APPNAME))
	fmt.Println()
	fmt.Println(col("CORE FLAGS", CY+B))
	fmt.Println("  -h, --help            Show this help")
	fmt.Println("      --version         Show version information")
	fmt.Println("      --howto           Show the HOW TO USE screen (legal, steps, nav)")
	fmt.Println("      --demo            Run a synthetic, self-contained demonstration")
	fmt.Println("      --input FILE      Input capture/log file (alias: --pcap)")
	fmt.Println("      --format FMT      Output format: txt|md|json|csv|sarif (default txt)")
	fmt.Println("      --output FILE     Write report to FILE instead of stdout")
	fmt.Println("      --batch DIR       Analyze every capture in a directory (aggregate table)")
	fmt.Println("      --fail-on SEV     CI gate: exit 2 if any finding >= critical|high|medium|low")
	fmt.Println("      --no-color        Disable ANSI colors")
	fmt.Println("      --selftest        Run built-in self-tests and exit")
	if hookUsageExtra != nil {
		fmt.Println()
		fmt.Println(col("TOOL FLAGS", CY+B))
		hookUsageExtra()
	}
	fmt.Println()
	fmt.Println(col("EXAMPLES", CY+B))
	fmt.Println("  " + strings.ToLower(APPNAME) + " --input capture.pcap --format sarif --output ap.sarif")
	fmt.Println("  " + strings.ToLower(APPNAME) + " --input probes.pcapng --format md")
	fmt.Println("  " + strings.ToLower(APPNAME) + " --demo --format json")
	fmt.Println()
	fmt.Println(col("CATEGORY", CY+B) + "  " + CATEGORY)
	fmt.Println(col("MITRE   ", CY+B) + "  " + MITRE)
	fmt.Println()
	fmt.Println(col("Authorized testing only. No warranty. See --howto for legal terms.", DIM))
}

func main() {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var showHelp, showHelpS, showVer, showHowto, demo bool
	fs.BoolVar(&showHelp, "help", false, "show help")
	fs.BoolVar(&showHelpS, "h", false, "show help")
	fs.BoolVar(&showVer, "version", false, "show version")
	fs.BoolVar(&showHowto, "howto", false, "show HOW TO USE")
	fs.BoolVar(&demo, "demo", false, "run synthetic demo")
	fs.StringVar(&flagInput, "input", "", "input capture/log file")
	fs.StringVar(&flagInput, "pcap", "", "input capture file (alias of --input)")
	fs.StringVar(&flagFormat, "format", "txt", "txt|md|json|csv|sarif")
	fs.StringVar(&flagOutput, "output", "", "write report to file")
	fs.BoolVar(&flagNoColor, "no-color", false, "disable colors")
	var selftest bool
	fs.BoolVar(&selftest, "selftest", false, "run built-in self-tests and exit")
	fs.StringVar(&flagBatch, "batch", "", "analyze every capture in a directory")
	fs.StringVar(&flagFailOn, "fail-on", "", "CI gate: exit 2 if any finding >= critical|high|medium|low")
	if hookRegisterFlags != nil {
		hookRegisterFlags(fs)
	}
	fs.Usage = printUsage
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			printUsage()
			return
		}
		errMsg(err.Error())
		os.Exit(2)
	}
	if flagNoColor {
		noColor = true
	}
	flagFormat = chooseFormat(flagFormat)
	if failRank(flagFailOn) < 0 {
		errMsg("--fail-on must be one of: critical|high|medium|low|none")
		os.Exit(2)
	}

	switch {
	case showHelp || showHelpS:
		printUsage()
		return
	case showVer:
		printVersion()
		return
	case selftest:
		os.Exit(runSelfTest())
	case showHowto:
		renderHowto(hookHowto())
		return
	case demo:
		rep := hookDemo()
		rep.computeGrade()
		rep.sortFindings()
		lastReport = rep
		if flagOutput == "" && flagFormat == "txt" {
			fmt.Println(col(APPNAME+" — synthetic demo run", CY+B))
		}
		writeOrShow(rep, flagFormat, flagOutput)
		return
	case flagBatch != "":
		os.Exit(runBatch(flagBatch, flagFormat, flagOutput, flagFailOn))
	case flagInput != "":
		rep, err := hookAnalyze(flagInput)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		rep.computeGrade()
		rep.sortFindings()
		lastReport = rep
		writeOrShow(rep, flagFormat, flagOutput)
		if code := gateExit(rep, flagFailOn); code != 0 {
			warnMsg("--fail-on " + flagFailOn + ": threshold met — exiting non-zero for CI.")
			os.Exit(code)
		}
		return
	}

	// No actionable flags → interactive TUI.
	if len(os.Args) == 1 {
		standardInteractive()
		return
	}
	// Flags given but nothing to do.
	printUsage()
}
