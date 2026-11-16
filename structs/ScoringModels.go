package structs

import "fmt"

type Config struct {
	MaxScore   float64                  `json:"max_score"`
	Heuristics map[string]HeuristicRule `json:"heuristics"`
}

func (config Config) Validate() error {
	if config.MaxScore <= 0 {
		return fmt.Errorf("scoring config max_score must be greater than zero")
	}
	if len(config.Heuristics) == 0 {
		return fmt.Errorf("scoring config must define at least one heuristic")
	}
	for id, rule := range config.Heuristics {
		if rule.Weight < 0 {
			return fmt.Errorf("scoring rule %q has a negative weight", id)
		}
		if rule.Max <= rule.Min {
			return fmt.Errorf("scoring rule %q must have max greater than min", id)
		}
	}
	return nil
}

type HeuristicRule struct {
	Weight float64 `json:"weight"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
	Invert bool    `json:"invert"`
}

type Result struct {
	FileSHA256    string
	Path          string
	Name          string
	Score         float64
	MaxScore      float64
	Contributions []Contribution
}

type Contribution struct {
	ID     HeuristicID
	Value  float64
	Score  float64
	Weight float64
}
