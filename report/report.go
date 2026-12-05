package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"rzwinkels/elf_scanner/structs"
)

var heuristicIDs = []structs.HeuristicID{
	structs.HeuristicHighEntropy,
	structs.HeuristicFewImports,
	structs.HeuristicUnusualSectionCount,
	structs.HeuristicUnusualSectionSize,
	structs.HeuristicSuspiciousPermissions,
	structs.HeuristicStrippedSymbols,
	structs.HeuristicArchitectureOutlier,
	structs.HeuristicSuspiciousStrings,
	structs.HeuristicSuspiciousSyscalls,
}

var columns = []string{
	"path", "name", "sha256", "label", "architecture", "class", "type", "size_bytes",
	"section_count", "segment_count", "imported_symbol_count", "is_stripped",
}

const fieldsPerHeuristic = 8

type CSVWriter struct {
	file   *os.File
	writer *csv.Writer
}

func NewCSVWriter(path string) (*CSVWriter, error) {
	file, err := os.Create(path)
	if err != nil {
		return nil, err
	}

	writer := csv.NewWriter(file)
	header := append([]string(nil), columns...)
	for _, id := range heuristicIDs {
		for _, field := range []string{"value", "unit", "evaluated", "triggered", "evidence", "weight", "score", "configured"} {
			header = append(header, string(id)+"_"+field)
		}
	}
	header = append(header, "total_score", "max_score", "error")

	if err := writer.Write(header); err != nil {
		file.Close()
		return nil, err
	}

	return &CSVWriter{file: file, writer: writer}, nil
}

// Write schrijft één rij per ELF. Lege velden betekenen dat een meting of score niet beschikbaar was.
func (out *CSVWriter) Write(binary structs.ELFBinary, results structs.ELFHeuristicResults, score structs.Result, scanErr error) error {
	row := []string{
		binary.Path, binary.Name, binary.SHA256, "", binary.Architecture, binary.Class,
		binary.Type, strconv.FormatInt(binary.Size, 10),
		strconv.Itoa(binary.SectionCount), strconv.Itoa(binary.SegmentCount),
		strconv.Itoa(len(binary.ImportedSymbols)), strconv.FormatBool(binary.IsStripped),
	}

	measured := make(map[structs.HeuristicID]structs.ELFHeuristicScore, len(results.Heuristics))
	for _, item := range results.Heuristics {
		measured[item.ID] = item
	}

	contributions := make(map[structs.HeuristicID]structs.Contribution, len(score.Contributions))
	for _, item := range score.Contributions {
		contributions[item.ID] = item
	}

	for _, id := range heuristicIDs {
		fields := make([]string, fieldsPerHeuristic)

		if item, ok := measured[id]; ok {
			fields[2] = strconv.FormatBool(item.Evaluated)
			if item.Evaluated {
				fields[0] = strconv.FormatFloat(item.Value, 'f', -1, 64)
				fields[1] = item.Unit
				fields[3] = strconv.FormatBool(item.Triggered)
			}
			if len(item.Evidence) > 0 {
				evidence, err := json.Marshal(item.Evidence)
				if err != nil {
					return err
				}
				fields[4] = string(evidence)
			}
		}

		if scanErr == nil {
			if item, ok := contributions[id]; ok {
				fields[5] = strconv.FormatFloat(item.Weight, 'f', -1, 64)
				fields[6] = strconv.FormatFloat(item.Score, 'f', -1, 64)
				fields[7] = "true"
			} else {
				fields[7] = "false"
			}
		}

		row = append(row, fields...)
	}

	if scanErr != nil {
		row = append(row, "", "", scanErr.Error())
	} else {
		row = append(row,
			strconv.FormatFloat(score.Score, 'f', -1, 64),
			strconv.FormatFloat(score.MaxScore, 'f', -1, 64),
			"",
		)
	}

	return out.writer.Write(row)
}

func (out *CSVWriter) Close() error {
	out.writer.Flush()
	writeErr := out.writer.Error()
	closeErr := out.file.Close()
	if writeErr != nil {
		return fmt.Errorf("write CSV: %w", writeErr)
	}
	return closeErr
}
