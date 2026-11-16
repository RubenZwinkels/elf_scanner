package scoring

import (
	"encoding/json"
	"fmt"
	"os"

	"rzwinkels/elf_scanner/structs"
)


func LoadConfig(path string) (structs.Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return structs.Config{}, err
	}
	defer file.Close()

	var config structs.Config
	if err := json.NewDecoder(file).Decode(&config); err != nil {
		return structs.Config{}, fmt.Errorf("decode scoring config: %w", err)
	}
	if err := config.Validate(); err != nil {
		return structs.Config{}, err
	}
	return config, nil
}


func Score(results structs.ELFHeuristicResults, config structs.Config) (structs.Result, error) {
	if err := config.Validate(); err != nil {
		return structs.Result{}, err
	}

	score := structs.Result{
		FileSHA256: results.FileSHA256,
		Path:       results.Path,
		Name:       results.Name,
		MaxScore:   config.MaxScore,
	}
	configuredWeight := 0.0
	for _, rule := range config.Heuristics {
		configuredWeight += rule.Weight
	}
	if configuredWeight == 0 {
		return score, nil
	}

	for _, heuristic := range results.Heuristics {
		if !heuristic.Evaluated {
			continue
		}
		rule, ok := config.Heuristics[string(heuristic.ID)]
		if !ok || rule.Weight == 0 {
			continue
		}

		normalized := (heuristic.Value - rule.Min) / (rule.Max - rule.Min)
		if rule.Invert {
			normalized = 1 - normalized
		}
		normalized = clamp(normalized, 0, 1)
		contribution := normalized * rule.Weight
		score.Score += contribution
		score.Contributions = append(score.Contributions, structs.Contribution{
			ID:     heuristic.ID,
			Value:  heuristic.Value,
			Score:  contribution,
			Weight: rule.Weight,
		})
	}

	score.Score = score.Score / configuredWeight * config.MaxScore
	return score, nil
}

func clamp(value, min, max float64) float64 {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}
