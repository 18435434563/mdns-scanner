package cmd

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/tal/mdns-scanner/pkg/model"
	"github.com/tal/mdns-scanner/pkg/netutil"
	"github.com/tal/mdns-scanner/scanner"
)

var (
	cidr       string
	ports      string
	timeout    int
	iface      string
	outputFmt  string
	verbose    bool
)

var rootCmd = &cobra.Command{
	Use:   "mdns-scanner",
	Short: "mDNS network asset discovery tool",
	Long: `mdns-scanner is a CLI tool for discovering network assets via mDNS (Multicast DNS) protocol.

It scans a specified IP subnet and port range, discovering services advertised via mDNS/DNS-SD,
and outputs detailed asset information including IP, port, hostname, and deep banner recognition
from TXT records.

Examples:
  mdns-scanner -c 192.168.1.0/24 -p 1-65535
  mdns-scanner -c 192.168.1.0/24 -p 80,443,445,548,5000 -t 10
  mdns-scanner -c 10.0.0.0/24 --interface en0 -v`,
	RunE: runScan,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.Flags().StringVarP(&cidr, "cidr", "c", "", "Target IP subnet in CIDR notation (e.g., 192.168.1.0/24)")
	rootCmd.Flags().StringVarP(&ports, "ports", "p", "all", "Port range to filter (e.g., 1-65535, 80,443, or 'all')")
	rootCmd.Flags().IntVarP(&timeout, "timeout", "t", 5, "Scan timeout in seconds per service type")
	rootCmd.Flags().StringVarP(&iface, "interface", "i", "", "Network interface to use (e.g., en0)")
	rootCmd.Flags().StringVarP(&outputFmt, "format", "f", "text", "Output format: text or json")
	rootCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose output")

	rootCmd.MarkFlagRequired("cidr")
}

func runScan(cmd *cobra.Command, args []string) error {
	// Parse port range
	portMap, err := netutil.ParsePortRange(ports)
	if err != nil {
		return fmt.Errorf("invalid port range: %w", err)
	}

	// Validate CIDR
	_, err = netutil.ExpandCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR: %w", err)
	}

	config := scanner.Config{
		CIDR:      cidr,
		Ports:     portMap,
		Timeout:   time.Duration(timeout) * time.Second,
		Interface: iface,
		Verbose:   verbose,
	}

	// Setup context with cancellation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle Ctrl+C
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Fprintln(os.Stderr, "\n[!] Scan interrupted, outputting partial results...")
		cancel()
	}()

	fmt.Fprintf(os.Stderr, "[*] mDNS Scanner v1.0.0\n")
	fmt.Fprintf(os.Stderr, "[*] Target: %s, Ports: %s, Timeout: %ds\n", cidr, ports, timeout)
	fmt.Fprintf(os.Stderr, "[*] Scanning...\n")

	s := scanner.New(config)
	assets, err := s.Scan(ctx)
	if err != nil {
		return fmt.Errorf("scan error: %w", err)
	}

	if len(assets) == 0 {
		fmt.Fprintf(os.Stderr, "[*] No mDNS assets discovered in %s\n", cidr)
		log.Println("[*] Tip: Ensure you are on the same local network segment as the target devices.")
		return nil
	}

	fmt.Fprintf(os.Stderr, "[*] Found %d assets\n\n", len(assets))

	// Output results
	switch outputFmt {
	case "json":
		fmt.Print(model.FormatJSON(assets))
	default:
		fmt.Print(model.FormatOutput(assets))
	}

	return nil
}
