package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	prefixcheck "github.com/dogasantos/prefixcheck/pkg/runner"
)

const version = "v1.0"

// Options holds the parsed command-line flags.
type Options struct {
	PrefixFile string
	TargetFile string
	IPAddress  string
	Version    bool
	Verbose    bool
	Mode       string
}

func parseOptions() *Options {
	options := &Options{}
	flag.StringVar(&options.PrefixFile, "p", "", "File with CIDR prefixes, one per line (use - for stdin)")
	flag.StringVar(&options.TargetFile, "t", "", "File with target IP addresses, one per line (use - for stdin)")
	flag.StringVar(&options.IPAddress, "r", "", "Classify a single IP address and print IP:label")
	flag.BoolVar(&options.Version, "i", false, "Print version information")
	flag.BoolVar(&options.Verbose, "v", false, "Verbose diagnostics on stderr")
	flag.StringVar(&options.Mode, "m", prefixcheck.ModeIP, "Output mode: ip, cidr or both")
	flag.Parse()
	return options
}

// readLines reads newline-separated input from a file. The name "-" reads
// from standard input.
func readLines(name string) ([]string, error) {
	var r io.Reader
	if name == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}

	var lines []string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines, scanner.Err()
}

func main() {
	options := parseOptions()

	if options.Version {
		fmt.Println(version)
		return
	}

	if options.IPAddress != "" {
		fmt.Printf("%s:%s\n", options.IPAddress, prefixcheck.Classify(options.IPAddress))
		return
	}

	if options.PrefixFile == "" || options.TargetFile == "" {
		fmt.Fprintln(os.Stderr, "usage: prefixcheck -p PREFIXES -t TARGETS [-m ip|cidr|both] [-v]")
		fmt.Fprintln(os.Stderr, "       prefixcheck -r IP")
		os.Exit(2)
	}

	mode := options.Mode
	if mode != prefixcheck.ModeIP && mode != prefixcheck.ModeCIDR && mode != prefixcheck.ModeBoth {
		fmt.Fprintf(os.Stderr, "invalid mode %q: use ip, cidr or both\n", mode)
		os.Exit(2)
	}

	if options.PrefixFile == "-" && options.TargetFile == "-" {
		fmt.Fprintln(os.Stderr, "cannot read both prefixes and targets from stdin")
		os.Exit(2)
	}

	prefixLines, err := readLines(options.PrefixFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading prefixes: %v\n", err)
		os.Exit(1)
	}
	targetLines, err := readLines(options.TargetFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading targets: %v\n", err)
		os.Exit(1)
	}

	prefixes, skippedPrefixes := prefixcheck.ParsePrefixes(prefixLines)
	addrs, skippedAddrs := prefixcheck.ParseAddrs(targetLines)

	if options.Verbose {
		fmt.Fprintf(os.Stderr, "[*] prefixes loaded: %d (skipped %d)\n", len(prefixes), skippedPrefixes)
		fmt.Fprintf(os.Stderr, "[*] targets loaded: %d (skipped %d)\n", len(addrs), skippedAddrs)
		fmt.Fprintf(os.Stderr, "[*] mode: %s\n", mode)
	}

	out := prefixcheck.Match(prefixes, addrs, mode)
	if len(out) > 0 {
		fmt.Println(strings.Join(out, "\n"))
	}
}
