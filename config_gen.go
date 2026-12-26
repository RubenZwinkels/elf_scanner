package main

import (
    "encoding/csv"
    "encoding/json"
    "fmt"
    "math"
    "os"
    "path/filepath"
    "sort"
    "strconv"
    "strings"
)

type genRule struct {
    Weight float64 `json:"weight"`
    Min    float64 `json:"min"`
    Max    float64 `json:"max"`
    Invert bool    `json:"invert"`
}

type genSample struct {
    ID       string
    Label    string
    Arch     string
    Baseline float64
    Features []float64
}

func genNumber(s string) (float64, error) {
    n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
    if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
        return 0, fmt.Errorf("invalid number %q", s)
    }
    return n, nil
}

func genField(row []string, columns map[string]int, name string) string {
    if i, ok := columns[name]; ok && i < len(row) {
        return strings.TrimSpace(row[i])
    }
    return ""
}

func genLabel(path, label string) (string, error) {
    folder := ""
    for _, part := range strings.Split(strings.ReplaceAll(path, "\\", "/"), "/") {
        if part == "benign" || part == "malicious" {
            folder = part
        }
    }
    switch strings.ToLower(strings.TrimSpace(label)) {
    case "", "unknown":
        if folder == "" {
            return "", fmt.Errorf("no label or benign/malicious directory for %q", path)
        }
        return folder, nil
    case "benign", "b", "0":
        label = "benign"
    case "malicious", "malware", "m", "1":
        label = "malicious"
    default:
        return "", fmt.Errorf("invalid label %q for %q", label, path)
    }
    if folder != "" && label != folder {
        return "", fmt.Errorf("label contradicts directory for %q", path)
    }
    return label, nil
}

func genLoadCSV(name string, names []string, rules []genRule) ([]genSample, error) {
    file, err := os.Open(name)
    if err != nil { return nil, err }
    defer file.Close()
    records, err := csv.NewReader(file).ReadAll()
    if err != nil { return nil, err }
    if len(records) < 2 { return nil, fmt.Errorf("CSV contains no samples") }
    columns := make(map[string]int)
    for i, heading := range records[0] { columns[strings.TrimSpace(heading)] = i }
    for _, required := range []string{"path", "sha256", "total_score", "error", "architecture"} {
        if _, ok := columns[required]; !ok { return nil, fmt.Errorf("missing CSV column %q", required) }
    }
    for _, key := range names {
        for _, suffix := range []string{"_value", "_evaluated", "_score", "_weight"} {
            if _, ok := columns[key+suffix]; !ok { return nil, fmt.Errorf("missing CSV column %q", key+suffix) }
        }
    }
    var samples []genSample
    seen := make(map[string]bool)
    counts := map[string]int{"benign": 0, "malicious": 0}
    for line, row := range records[1:] {
        path := genField(row, columns, "path")
        if path == "" { return nil, fmt.Errorf("row %d: missing path", line+2) }
        if msg := genField(row, columns, "error"); msg != "" {
            return nil, fmt.Errorf("row %d (%s): scanner error: %s", line+2, path, msg)
        }
        id := genField(row, columns, "sha256")
        if id == "" || seen[id] { return nil, fmt.Errorf("row %d: missing or duplicate SHA-256: %s", line+2, id) }
        seen[id] = true
        label, err := genLabel(path, genField(row, columns, "label"))
        if err != nil { return nil, err }
        reported, err := genNumber(genField(row, columns, "total_score"))
        if err != nil { return nil, fmt.Errorf("row %d: %w", line+2, err) }
        sample := genSample{ID: id, Label: label, Arch: genField(row, columns, "architecture"), Baseline: reported, Features: make([]float64, len(names))}
        var reconstructed float64
        for i, key := range names {
            rule := rules[i]
            if rule.Max <= rule.Min || rule.Weight < 0 || math.IsNaN(rule.Weight) || math.IsInf(rule.Weight, 0) {
                return nil, fmt.Errorf("invalid config bounds or weight for %s", key)
            }
            evaluated := genField(row, columns, key+"_evaluated")
            if evaluated != "true" && evaluated != "false" { return nil, fmt.Errorf("row %d: invalid %s_evaluated", line+2, key) }
            if evaluated == "false" {
                if genField(row, columns, key+"_score") != "" { return nil, fmt.Errorf("row %d: unevaluated %s has score", line+2, key) }
                continue
            }
            raw, err := genNumber(genField(row, columns, key+"_value"))
            if err != nil { return nil, fmt.Errorf("row %d %s: %w", line+2, key, err) }
            csvWeight, err := genNumber(genField(row, columns, key+"_weight"))
            if err != nil { return nil, fmt.Errorf("row %d %s weight: %w", line+2, key, err) }
            if math.Abs(csvWeight-rule.Weight) > 1e-8 { return nil, fmt.Errorf("row %d %s: CSV weight %g != config weight %g", line+2, key, csvWeight, rule.Weight) }
            fraction := math.Max(0, math.Min(1, (raw-rule.Min)/(rule.Max-rule.Min)))
            if rule.Invert { fraction = 1 - fraction }
            actual, err := genNumber(genField(row, columns, key+"_score"))
            if err != nil { return nil, fmt.Errorf("row %d %s score: %w", line+2, key, err) }
            if math.Abs(actual-fraction*rule.Weight) > 1e-5 {
                return nil, fmt.Errorf("row %d %s: calculated %.6f != CSV %.6f", line+2, key, fraction*rule.Weight, actual)
            }
            sample.Features[i] = fraction
            reconstructed += actual
        }
        if math.Abs(reconstructed-reported) > 1e-5 {
            return nil, fmt.Errorf("row %d: contributions %.6f != total %.6f; unconfigured scoring or incompatible CSV", line+2, reconstructed, reported)
        }
        counts[label]++
        samples = append(samples, sample)
    }
    if counts["benign"] == 0 || counts["malicious"] == 0 { return nil, fmt.Errorf("both labels must occur") }
    return samples, nil
}

func genScores(samples []genSample, weights []int) []float64 {
    result := make([]float64, len(samples))
    for i, sample := range samples {
        for j, fraction := range sample.Features { result[i] += fraction * float64(weights[j]) }
    }
    return result
}

func genAUC(samples []genSample, scores []float64) float64 {
    var points, pairs float64
    for i, a := range samples {
        if a.Label != "malicious" { continue }
        for j, b := range samples {
            if b.Label != "benign" { continue }
            pairs++
            if scores[i] > scores[j]+1e-9 { points++ } else if math.Abs(scores[i]-scores[j]) <= 1e-9 { points += 0.5 }
        }
    }
    return points / pairs
}

func genDistance(weights, base []int) int {
    distance := 0
    for i := range weights {
        delta := weights[i] - base[i]
        if delta < 0 { delta = -delta }
        distance += delta
    }
    return distance
}

func genSummary(samples []genSample, scores []float64) {
    for _, label := range []string{"benign", "malicious"} {
        values := []float64{}
        for i, s := range samples { if s.Label == label { values = append(values, scores[i]) } }
        sort.Float64s(values)
        sum := 0.0
        for _, value := range values { sum += value }
        fmt.Printf("%s: n=%d min=%.2f median=%.2f mean=%.2f max=%.2f\n", label, len(values), values[0], (values[(len(values)-1)/2]+values[len(values)/2])/2, sum/float64(len(values)), values[len(values)-1])
    }
}

func runGenConfig(csvPath, configPath, outputPath string) error {
    if csvPath == "" || configPath == "" || outputPath == "" { return fmt.Errorf("--results, --config and --config-out are required") }
    inAbs, err := filepath.Abs(configPath)
    if err != nil { return err }
    outAbs, err := filepath.Abs(outputPath)
    if err != nil { return err }
    if inAbs == outAbs { return fmt.Errorf("output must not overwrite input config") }
    data, err := os.ReadFile(configPath)
    if err != nil { return err }
    var document map[string]json.RawMessage
    if err = json.Unmarshal(data, &document); err != nil { return err }
    var original map[string]json.RawMessage
    if err = json.Unmarshal(document["heuristics"], &original); err != nil || len(original) == 0 { return fmt.Errorf("config must have heuristics object: %v", err) }
    names := make([]string, 0, len(original))
    for key := range original { names = append(names, key) }
    sort.Strings(names)
    rules := make([]genRule, len(names))
    base := make([]int, len(names))
    totalWeight := 0
    for i, name := range names {
        if err = json.Unmarshal(original[name], &rules[i]); err != nil { return fmt.Errorf("rule %s: %w", name, err) }
        weight := rules[i].Weight
        if weight < 0 || weight > 100 || weight != math.Trunc(weight) { return fmt.Errorf("rule %s: weight must be an integer in 0..100", name) }
        base[i] = int(weight)
        totalWeight += base[i]
    }
    if totalWeight != 100 { return fmt.Errorf("baseline weights sum to %d, expected 100 (fixed score scale)", totalWeight) }
    samples, err := genLoadCSV(csvPath, names, rules)
    if err != nil { return err }
    baselineScores := genScores(samples, base)
    baselineAUC := genAUC(samples, baselineScores)
    best := append([]int(nil), base...)
    bestAUC := baselineAUC
    // Move weight between rules: total stays 100; only tested, representable configs are written.
    for _, step := range []int{10, 5, 1} {
        for {
            next := append([]int(nil), best...)
            nextAUC := bestAUC
            for source := range best {
                for target := range best {
                    if source == target || best[source] < step || best[target]+step > 100 { continue }
                    trial := append([]int(nil), best...)
                    trial[source] -= step
                    trial[target] += step
                    metric := genAUC(samples, genScores(samples, trial))
                    if metric > nextAUC+1e-10 || (metric > bestAUC+1e-10 && math.Abs(metric-nextAUC) <= 1e-10 && genDistance(trial, base) < genDistance(next, base)) {
                        next, nextAUC = trial, metric
                    }
                }
            }
            if nextAUC <= bestAUC+1e-10 { break }
            best, bestAUC = next, nextAUC
        }
    }
    fmt.Printf("Samples: %d; benign/malicious: ", len(samples))
    benign := 0
    architecture := map[string]map[string]int{}
    for _, s := range samples {
        if s.Label == "benign" { benign++ }
        if architecture[s.Arch] == nil { architecture[s.Arch] = map[string]int{} }
        architecture[s.Arch][s.Label]++
    }
    fmt.Printf("%d/%d\nArchitecture/label coverage: %v\n", benign, len(samples)-benign, architecture)
    fmt.Printf("Pairwise ranking (ties count as 0.5): baseline %.4f -> candidate %.4f\n", baselineAUC, bestAUC)
    fmt.Println("Baseline scores:")
    genSummary(samples, baselineScores)
    fmt.Println("Candidate scores:")
    genSummary(samples, genScores(samples, best))
    for i, name := range names { fmt.Printf("%-26s %3d -> %3d\n", name, base[i], best[i]) }
    if bestAUC <= baselineAUC+1e-10 { fmt.Println("No ranking improvement found; original config retained.") }
    for i, name := range names {
        var fields map[string]json.RawMessage
        if err = json.Unmarshal(original[name], &fields); err != nil { return err }
        fields["weight"], err = json.Marshal(best[i])
        if err != nil { return err }
        original[name], err = json.Marshal(fields)
        if err != nil { return err }
    }
    document["heuristics"], err = json.Marshal(original)
    if err != nil { return err }
    output, err := json.MarshalIndent(document, "", "  ")
    if err != nil { return err }
    file, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
    if err != nil { return err }
    if _, err = file.Write(append(output, '\n')); err != nil { file.Close(); return err }
    return file.Close()
}
