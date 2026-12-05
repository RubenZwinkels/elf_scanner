// Package evaluation reads ELF scanner CSV exports and evaluates their scores
// against labels inferred from the binary path.
package evaluation

import (
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Label string

const (
	LabelUnknown   Label = "unknown"
	LabelBenign    Label = "benign"
	LabelMalicious Label = "malicious"
)

// Record is one scanner result row with a label derived from its binary path.
type Record struct {
	Path       string
	SHA256     string
	Label      Label
	Score      float64
	MaxScore   float64
	AnalysisErr string
}

// Dataset contains all rows read from a scanner CSV export.
type Dataset struct {
	Records []Record
}

// ScoreSummary describes score distribution for one dataset label.
type ScoreSummary struct {
	Count int
	Min   float64
	Max   float64
	Mean  float64
}

// Metrics contains classification results at one score threshold.
type Metrics struct {
	Threshold float64
	TruePositive  int
	FalsePositive int
	TrueNegative  int
	FalseNegative int
	Skipped       int
}

func (m Metrics) Total() int {
	return m.TruePositive + m.FalsePositive + m.TrueNegative + m.FalseNegative
}

func (m Metrics) Accuracy() float64 {
	if m.Total() == 0 {
		return 0
	}
	return float64(m.TruePositive+m.TrueNegative) / float64(m.Total())
}

func (m Metrics) Precision() float64 {
	denominator := m.TruePositive + m.FalsePositive
	if denominator == 0 {
		return 0
	}
	return float64(m.TruePositive) / float64(denominator)
}

func (m Metrics) Recall() float64 {
	denominator := m.TruePositive + m.FalseNegative
	if denominator == 0 {
		return 0
	}
	return float64(m.TruePositive) / float64(denominator)
}

func (m Metrics) F1() float64 {
	precision := m.Precision()
	recall := m.Recall()
	if precision+recall == 0 {
		return 0
	}
	return 2 * precision * recall / (precision + recall)
}

// LabelFromPath derives the ground-truth label from a directory named benign or
// malicious. It searches from the direct parent upwards, so nested folders work.
func LabelFromPath(binaryPath string) Label {
	cleanPath := filepath.Clean(binaryPath)
	directory := filepath.Dir(cleanPath)

	for directory != "." && directory != string(filepath.Separator) {
		switch strings.ToLower(filepath.Base(directory)) {
		case string(LabelBenign):
			return LabelBenign
		case string(LabelMalicious):
			return LabelMalicious
		}

		parent := filepath.Dir(directory)
		if parent == directory {
			break
		}
		directory = parent
	}

	return LabelUnknown
}

// LoadCSV reads a scanner CSV export. The label column is intentionally ignored:
// labels are derived from each binary's path to keep datasets easy to reorganize.
func LoadCSV(csvPath string) (Dataset, error) {
	file, err := os.Open(csvPath)
	if err != nil {
		return Dataset{}, err
	}
	defer file.Close()

	reader := csv.NewReader(file)
	header, err := reader.Read()
	if err != nil {
		return Dataset{}, fmt.Errorf("read CSV header: %w", err)
	}

	columns := make(map[string]int, len(header))
	for index, name := range header {
		columns[name] = index
	}
	for _, required := range []string{"path", "sha256", "total_score", "max_score", "error"} {
		if _, exists := columns[required]; !exists {
			return Dataset{}, fmt.Errorf("CSV is missing required column %q", required)
		}
	}

	var dataset Dataset
	line := 1
	for {
		line++
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Dataset{}, fmt.Errorf("read CSV line %d: %w", line, err)
		}

		path := valueAt(row, columns["path"])
		analysisErr := valueAt(row, columns["error"])
		record := Record{
			Path:        path,
			SHA256:      valueAt(row, columns["sha256"]),
			Label:       LabelFromPath(path),
			AnalysisErr: analysisErr,
		}

		if analysisErr == "" {
			record.Score, err = parseFloat(valueAt(row, columns["total_score"]), "total_score", line)
			if err != nil {
				return Dataset{}, err
			}
			record.MaxScore, err = parseFloat(valueAt(row, columns["max_score"]), "max_score", line)
			if err != nil {
				return Dataset{}, err
			}
		}

		dataset.Records = append(dataset.Records, record)
	}

	return dataset, nil
}

// EvaluateThreshold treats a score greater than or equal to threshold as malicious.
// Rows with an analysis error or no benign/malicious parent directory are skipped.
func (dataset Dataset) EvaluateThreshold(threshold float64) Metrics {
	metrics := Metrics{Threshold: threshold}

	for _, record := range dataset.Records {
		if record.AnalysisErr != "" || record.Label == LabelUnknown {
			metrics.Skipped++
			continue
		}

		predictedMalicious := record.Score >= threshold
		switch {
		case record.Label == LabelMalicious && predictedMalicious:
			metrics.TruePositive++
		case record.Label == LabelMalicious:
			metrics.FalseNegative++
		case predictedMalicious:
			metrics.FalsePositive++
		default:
			metrics.TrueNegative++
		}
	}

	return metrics
}

// BestF1Threshold evaluates every distinct usable score and returns the threshold
// with the greatest F1 score. Equal F1 values prefer the lower threshold.
func (dataset Dataset) BestF1Threshold() (Metrics, error) {
	thresholds := make(map[float64]struct{})
	for _, record := range dataset.Records {
		if record.AnalysisErr == "" && record.Label != LabelUnknown {
			thresholds[record.Score] = struct{}{}
		}
	}
	if len(thresholds) == 0 {
		return Metrics{}, fmt.Errorf("no labelled, successfully analyzed CSV rows available")
	}

	values := make([]float64, 0, len(thresholds))
	for threshold := range thresholds {
		values = append(values, threshold)
	}
	sort.Float64s(values)

	best := dataset.EvaluateThreshold(values[0])
	for _, threshold := range values[1:] {
		candidate := dataset.EvaluateThreshold(threshold)
		if candidate.F1() > best.F1() {
			best = candidate
		}
	}
	return best, nil
}

// Summary returns score distribution for benign or malicious rows. Failed and
// unknown-label rows are excluded because they do not have usable scores.
func (dataset Dataset) Summary(label Label) ScoreSummary {
	summary := ScoreSummary{Min: math.Inf(1), Max: math.Inf(-1)}
	for _, record := range dataset.Records {
		if record.Label != label || record.AnalysisErr != "" {
			continue
		}
		summary.Count++
		summary.Min = math.Min(summary.Min, record.Score)
		summary.Max = math.Max(summary.Max, record.Score)
		summary.Mean += record.Score
	}
	if summary.Count == 0 {
		summary.Min = 0
		summary.Max = 0
		return summary
	}
	summary.Mean /= float64(summary.Count)
	return summary
}

func valueAt(row []string, index int) string {
	if index < 0 || index >= len(row) {
		return ""
	}
	return row[index]
}

func parseFloat(value, column string, line int) (float64, error) {
	if value == "" {
		return 0, fmt.Errorf("CSV line %d has no %s value", line, column)
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s on CSV line %d: %w", column, line, err)
	}
	return parsed, nil
}
