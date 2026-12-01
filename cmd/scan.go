package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/renderer"
	"github.com/olekukonko/tablewriter/tw"
	"github.com/spf13/cobra"

	"github.com/francescocitti/go-escalation-check/internal/escalation"
	"github.com/francescocitti/go-escalation-check/internal/iam"
	"github.com/francescocitti/go-escalation-check/internal/jit"
	"github.com/francescocitti/go-escalation-check/internal/terraform"
)

var (
	snapshotFile string
	awsProfile   string
	awsRegion    string
	outputFormat string
	genJIT       bool
	genTerraform bool
	outDir       string
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan AWS IAM configuration for privilege escalation paths",
	Long: `Scan reads your AWS IAM configuration (from a live account or a JSON snapshot),
builds a directed permission graph, and identifies all privilege escalation paths
to administrator-level access.

Each finding includes the affected principal, escalation technique, required IAM
actions, and the corresponding MITRE ATT&CK technique ID.

Examples:
  # Scan from a saved snapshot (no AWS credentials needed)
  go-escalation-check scan --snapshot testdata/sample_snapshot.json

  # Scan a live account using the default AWS profile
  go-escalation-check scan

  # Scan and export JIT policies + Terraform HCL
  go-escalation-check scan --snapshot testdata/sample_snapshot.json --jit --terraform --outdir ./remediation`,
	RunE: runScan,
}

func init() {
	rootCmd.AddCommand(scanCmd)

	scanCmd.Flags().StringVar(&snapshotFile, "snapshot", "", "path to IAM snapshot JSON file (skips live API)")
	scanCmd.Flags().StringVar(&awsProfile, "profile", "", "AWS named profile")
	scanCmd.Flags().StringVar(&awsRegion, "region", "us-east-1", "AWS region")
	scanCmd.Flags().StringVar(&outputFormat, "format", "table", "output format: table, json")
	scanCmd.Flags().BoolVar(&genJIT, "jit", false, "write JIT restriction policies to --outdir")
	scanCmd.Flags().BoolVar(&genTerraform, "terraform", false, "write Terraform HCL remediation to --outdir")
	scanCmd.Flags().StringVar(&outDir, "outdir", ".", "output directory for generated files")
}

func runScan(cmd *cobra.Command, args []string) error {
	var (
		snap *iam.AccountSnapshot
		err  error
	)

	if snapshotFile != "" {
		fmt.Fprintf(os.Stderr, "Loading IAM snapshot: %s\n", snapshotFile)
		snap, err = iam.LoadSnapshot(snapshotFile)
	} else {
		fmt.Fprintf(os.Stderr, "Connecting to AWS (profile=%q region=%q)\n", awsProfile, awsRegion)
		snap, err = iam.LoadLive(awsProfile, awsRegion)
	}
	if err != nil {
		return fmt.Errorf("loading IAM data: %w", err)
	}

	fmt.Fprintf(os.Stderr, "Loaded  %d users  %d roles  %d groups  %d managed policies\n\n",
		len(snap.Users), len(snap.Roles), len(snap.Groups), len(snap.Policies))

	findings := escalation.Check(snap)

	if len(findings) == 0 {
		fmt.Println("No privilege escalation paths found.")
		return nil
	}

	switch outputFormat {
	case "table":
		printTable(findings)
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(findings); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q (use table or json)", outputFormat)
	}

	if !genJIT && !genTerraform {
		return nil
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("creating output directory: %w", err)
	}

	if genJIT {
		policies := jit.Generate(findings)
		outPath := filepath.Join(outDir, "jit_policies.json")
		f, err := os.Create(outPath)
		if err != nil {
			return fmt.Errorf("creating JIT policy file: %w", err)
		}
		defer f.Close()
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		if err := enc.Encode(policies); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "\nJIT policies  -> %s\n", outPath)
	}

	if genTerraform {
		hcl := terraform.Export(findings)
		outPath := filepath.Join(outDir, "iam_remediation.tf")
		if err := os.WriteFile(outPath, []byte(hcl), 0o644); err != nil {
			return fmt.Errorf("writing Terraform file: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Terraform HCL -> %s\n", outPath)
	}

	return nil
}

func printTable(findings []escalation.Finding) {
	table := tablewriter.NewTable(os.Stdout,
		tablewriter.WithRenderer(renderer.NewBlueprint(tw.Rendition{
			Symbols: tw.NewSymbols(tw.StyleASCII),
		})),
		// wrap long technique names; 44 includes the cell padding (42 of text)
		tablewriter.WithColumnWidths(tw.NewMapper[int, int]().Set(2, 44)),
		tablewriter.WithRowAutoWrap(tw.WrapNormal),
		// headers are already upper case; auto format would also upper case the ANSI codes
		tablewriter.WithHeaderAutoFormat(tw.Off),
	)
	table.Header(
		ansi("PRINCIPAL", ansiBold),
		ansi("KIND", ansiBold),
		ansi("TECHNIQUE", ansiBold),
		ansi("MITRE", ansiBold),
		ansi("SEVERITY", ansiBold),
	)

	for _, f := range findings {
		sevColor := severityColor(f.Severity)
		if err := table.Append([]string{
			ansi(f.PrincipalName, ansiBold),
			ansi(f.PrincipalKind, ansiCyan),
			f.Technique.Name,
			ansi(f.MITRE.SubtechniqueID, ansiBlue),
			ansi(strings.ToUpper(f.Severity), sevColor, ansiBold),
		}); err != nil {
			fmt.Fprintf(os.Stderr, "table: %v\n", err)
		}
	}

	if err := table.Render(); err != nil {
		fmt.Fprintf(os.Stderr, "table: %v\n", err)
	}
	fmt.Printf("\n%d finding(s) across %d principal(s)\n", len(findings), uniquePrincipals(findings))
}

// ANSI SGR codes used to colour the table cells.
const (
	ansiBold   = "1"
	ansiRed    = "31"
	ansiYellow = "33"
	ansiBlue   = "34"
	ansiCyan   = "36"
	ansiWhite  = "37"
)

func ansi(s string, codes ...string) string {
	return "\x1b[" + strings.Join(codes, ";") + "m" + s + "\x1b[0m"
}

func severityColor(sev string) string {
	switch sev {
	case "critical":
		return ansiRed
	case "high":
		return ansiYellow
	case "medium":
		return ansiCyan
	default:
		return ansiWhite
	}
}

func uniquePrincipals(findings []escalation.Finding) int {
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.PrincipalARN] = true
	}
	return len(seen)
}
