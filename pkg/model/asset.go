package model

import (
	"fmt"
	"sort"
	"strings"
)

// Service represents a discovered mDNS service instance.
type Service struct {
	Port        int
	Protocol    string // tcp or udp
	ServiceType string // e.g., "http", "smb", "workstation"
	InstanceName string
	IPv4        string
	IPv6        string
	Hostname    string
	TTL         uint32
	TXTRecords  map[string]string // Key-value pairs from TXT records
	RawTXT      []string          // Raw TXT entries
}

// Asset represents a discovered host with its services.
type Asset struct {
	IP       string
	Hostname string
	Services []Service
	PTRRecords []string // All PTR record names discovered
}

// FormatOutput formats the asset information in the required output format.
func FormatOutput(assets []*Asset) string {
	var sb strings.Builder

	for i, asset := range assets {
		if i > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString(fmt.Sprintf("========================================\n"))
		sb.WriteString(fmt.Sprintf("Host: %s (%s)\n", asset.Hostname, asset.IP))
		sb.WriteString(fmt.Sprintf("========================================\n"))

		if len(asset.Services) > 0 {
			sb.WriteString("services:\n")
			for _, svc := range asset.Services {
				if svc.Port > 0 {
					sb.WriteString(fmt.Sprintf("  %d/%s %s:\n", svc.Port, svc.Protocol, svc.ServiceType))
				} else {
					sb.WriteString(fmt.Sprintf("  %s:\n", svc.ServiceType))
				}
				sb.WriteString(fmt.Sprintf("    Name=%s\n", svc.InstanceName))
				if svc.IPv4 != "" {
					sb.WriteString(fmt.Sprintf("    IPv4=%s\n", svc.IPv4))
				}
				if svc.IPv6 != "" {
					sb.WriteString(fmt.Sprintf("    IPv6=%s\n", svc.IPv6))
				}
				if svc.Hostname != "" {
					sb.WriteString(fmt.Sprintf("    Hostname=%s\n", svc.Hostname))
				}
				sb.WriteString(fmt.Sprintf("    TTL=%d\n", svc.TTL))

				// Output TXT records as banner information
				if len(svc.TXTRecords) > 0 {
					sb.WriteString("    ")
					keys := make([]string, 0, len(svc.TXTRecords))
					for k := range svc.TXTRecords {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					pairs := make([]string, 0, len(keys))
					for _, k := range keys {
						pairs = append(pairs, fmt.Sprintf("%s=%s", k, svc.TXTRecords[k]))
					}
					sb.WriteString(strings.Join(pairs, ","))
					sb.WriteString("\n")
				} else if len(svc.RawTXT) > 0 {
					for _, txt := range svc.RawTXT {
						sb.WriteString(fmt.Sprintf("    %s\n", txt))
					}
				}
			}
		}

		if len(asset.PTRRecords) > 0 {
			sb.WriteString("answers:\n")
			sb.WriteString("  PTR:\n")
			for _, ptr := range asset.PTRRecords {
				sb.WriteString(fmt.Sprintf("    %s\n", ptr))
			}
		}
	}

	return sb.String()
}

// FormatJSON formats assets as JSON-like structured output.
func FormatJSON(assets []*Asset) string {
	var sb strings.Builder
	sb.WriteString("[\n")
	for i, asset := range assets {
		if i > 0 {
			sb.WriteString(",\n")
		}
		sb.WriteString(fmt.Sprintf("  {\n"))
		sb.WriteString(fmt.Sprintf("    \"ip\": \"%s\",\n", asset.IP))
		sb.WriteString(fmt.Sprintf("    \"hostname\": \"%s\",\n", asset.Hostname))
		sb.WriteString(fmt.Sprintf("    \"services\": [\n"))
		for j, svc := range asset.Services {
			if j > 0 {
				sb.WriteString(",\n")
			}
			sb.WriteString(fmt.Sprintf("      {\n"))
			sb.WriteString(fmt.Sprintf("        \"port\": %d,\n", svc.Port))
			sb.WriteString(fmt.Sprintf("        \"protocol\": \"%s\",\n", svc.Protocol))
			sb.WriteString(fmt.Sprintf("        \"service_type\": \"%s\",\n", svc.ServiceType))
			sb.WriteString(fmt.Sprintf("        \"instance_name\": \"%s\",\n", svc.InstanceName))
			sb.WriteString(fmt.Sprintf("        \"hostname\": \"%s\",\n", svc.Hostname))
			sb.WriteString(fmt.Sprintf("        \"ipv4\": \"%s\",\n", svc.IPv4))
			sb.WriteString(fmt.Sprintf("        \"ipv6\": \"%s\",\n", svc.IPv6))
			sb.WriteString(fmt.Sprintf("        \"ttl\": %d,\n", svc.TTL))

			sb.WriteString(fmt.Sprintf("        \"banner\": {"))
			if len(svc.TXTRecords) > 0 {
				sb.WriteString("\n")
				keys := make([]string, 0, len(svc.TXTRecords))
				for k := range svc.TXTRecords {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for ki, k := range keys {
					if ki > 0 {
						sb.WriteString(",\n")
					}
					sb.WriteString(fmt.Sprintf("          \"%s\": \"%s\"", k, svc.TXTRecords[k]))
				}
				sb.WriteString("\n        ")
			}
			sb.WriteString("}\n")
			sb.WriteString(fmt.Sprintf("      }"))
		}
		sb.WriteString("\n    ]\n")
		sb.WriteString(fmt.Sprintf("  }"))
	}
	sb.WriteString("\n]\n")
	return sb.String()
}
