package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"rzwinkels/elf_scanner/heuristics"
	"rzwinkels/elf_scanner/logger"
	"rzwinkels/elf_scanner/report"
	"rzwinkels/elf_scanner/scoring"
	"rzwinkels/elf_scanner/structs"
	"rzwinkels/elf_scanner/utils"
)

func main() {
	var scan, genConfig bool
	args := make([]string, 0, len(os.Args)-1)
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--scan", "-scan":
			scan = true
		case "--gen-config", "-gen-config":
			genConfig = true
		default:
			args = append(args, arg)
		}
	}
	if scan && genConfig {
		fmt.Fprintln(os.Stderr, "choose either --scan or --gen-config")
		os.Exit(2)
	}
	if genConfig {
		generateConfig(args)
		return
	}
	runScan(args) // No mode flag keeps the original -path usage working.
}

func generateConfig(args []string) {
	flags := flag.NewFlagSet("gen-config", flag.ExitOnError)
	results := flags.String("results", "", "scanner results CSV")
	config := flags.String("config", "", "baseline scoring JSON configuration")
	output := flags.String("config-out", "", "new JSON configuration (must not exist)")
	flags.Parse(args)
	if flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments:", flags.Args())
		os.Exit(2)
	}
	if err := runGenConfig(*results, *config, *output); err != nil {
		fmt.Fprintln(os.Stderr, "config generation:", err)
		os.Exit(1)
	}
	fmt.Println("Wrote", *output)
}

func runScan(args []string) {
	startTime := time.Now()
	flags := flag.NewFlagSet("scan", flag.ExitOnError)
	inputPath := flags.String("path", "", "path to a file or directory")
	logLevel := flags.String("log-level", "info", "minimum log level: info, warning, or critical")
	scoringConfigPath := flags.String("scoring-config", "scoring/config.json", "path to the scoring JSON configuration")
	csvPath := flags.String("csv", "results.csv", "path to CSV output")
	flags.Parse(args)
	if flags.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional arguments:", flags.Args())
		os.Exit(2)
	}

	level, err := logger.ParseLevel(*logLevel)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	log := logger.New(os.Stderr, level)
	utils.PrintBanner(log)

	if *inputPath == "" {
		log.Critical("missing required -path flag")
		log.Critical("usage: elf_scanner [--scan] -path <file-or-directory> [-scoring-config scoring/config.json] [-csv results.csv] [-log-level info|warning|critical]")
		log.Critical("   or: elf_scanner --gen-config -results <results.csv> -config <baseline.json> -config-out <candidate.json>")
		os.Exit(2)
	}

	scoringConfig, err := scoring.LoadConfig(*scoringConfigPath)
	if err != nil {
		log.Critical("failed to load scoring config: %v", err)
		os.Exit(1)
	}

	inputAbs, err := filepath.Abs(*inputPath)
	if err != nil {
		log.Critical("failed to resolve input path: %v", err)
		os.Exit(2)
	}
	csvAbs, err := filepath.Abs(*csvPath)
	if err != nil || inputAbs == csvAbs {
		log.Critical("CSV output must differ from the input path")
		os.Exit(2)
	}

	log.Info("scanning %s", *inputPath)
	binaries, err := CollectELFBinaries(*inputPath)
	if err != nil {
		log.Critical("failed to read path: %v", err)
		os.Exit(1)
	}
	log.Info("found %d ELF binaries", len(binaries))

	for _, binary := range binaries {
		binaryAbs, err := filepath.Abs(binary.Path)
		if err == nil && binaryAbs == csvAbs {
			log.Critical("CSV output must not overwrite a scanned ELF")
			os.Exit(2)
		}
	}

	output, err := report.NewCSVWriter(*csvPath)
	if err != nil {
		log.Critical("failed to create CSV output: %v", err)
		os.Exit(1)
	}

	for _, binary := range binaries {
		binary.Print(log)

		results, scanErr := heuristics.EvaluateELFHeuristics(binary)
		if scanErr != nil {
			log.Warning("failed to analyze %s: %v", binary.Path, scanErr)
			if err := output.Write(binary, results, structs.Result{}, scanErr); err != nil {
				output.Close()
				log.Critical("failed to write CSV: %v", err)
				os.Exit(1)
			}
			log.Println()
			continue
		}

		results.Print(log)
		score, err := scoring.Score(results, scoringConfig)
		if err != nil {
			log.Warning("failed to score heuristics for %s: %v", binary.Path, err)
			if err := output.Write(binary, results, structs.Result{}, err); err != nil {
				output.Close()
				log.Critical("failed to write CSV: %v", err)
				os.Exit(1)
			}
			log.Println()
			continue
		}

		log.Warning("final score for %s: %.2f/%.2f", score.Name, score.Score, score.MaxScore)
		if err := output.Write(binary, results, score, nil); err != nil {
			output.Close()
			log.Critical("failed to write CSV: %v", err)
			os.Exit(1)
		}

		log.Println()
	}

	if err := output.Close(); err != nil {
		log.Critical("failed to close CSV output: %v", err)
		os.Exit(1)
	}

	duration := time.Since(startTime)
	log.Info("scanned %d ELFs in %s; CSV: %s", len(binaries), duration, *csvPath)
	if len(binaries) > 0 {
		log.Info("average time per ELF: %s", duration/time.Duration(len(binaries)))
	}
}
