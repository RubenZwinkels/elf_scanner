package heuristics

import (
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"rzwinkels/elf_scanner/structs"
)

// GNU objdump toont op sommige ISA's instructiebytes per byte, op andere als woorden.
var objdumpInstruction = regexp.MustCompile(`^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2,8}\s+)+([a-zA-Z_.][a-zA-Z0-9_.]*)\s*(.*)$`)

var syscallArchitectures = map[string]string{
	"EM_386":    "ELFCLASS32",
	"EM_X86_64": "ELFCLASS64",
	"EM_PPC":    "ELFCLASS32",
	"EM_MIPS":   "", // MIPS heeft zowel 32- als 64-bit ELF-bestanden.
	"EM_ARM":    "ELFCLASS32",
	"EM_SH":     "ELFCLASS32",
	"EM_AARCH64": "ELFCLASS64",
}

func isCallInstruction(mnemonic string) bool {
	switch mnemonic {
	case "call", "callq", "bl", "blx", "jal", "jalr", "bctrl", "bsr", "jsr":
		return true
	}
	return false
}

// De nummers hieronder gelden alleen voor Linux x86-64; wrappernamen kunnen
// ook op andere ondersteunde architecturen worden herkend.
type syscallCandidate struct {
	name     string
	category string
	number   uint64
}

var syscallCandidates = []syscallCandidate{
	{"socket", "network", 41},
	{"connect", "network", 42},
	{"sendto", "network", 44},
	{"recvfrom", "network", 45},
	{"fork", "process", 57},
	{"clone", "process", 56},
	{"execve", "process", 59},
	{"execveat", "process", 322},
	{"openat", "filesystem", 257},
	{"unlinkat", "filesystem", 263},
	{"chmod", "filesystem", 90},
	{"mmap", "memory", 9},
	{"mprotect", "memory", 10},
}

// Imports zonder aantoonbare call leveren geen meting of punten op.
func applySuspiciousSyscalls(binary structs.ELFBinary, results *structs.ELFHeuristicResults) error {
	var result *structs.ELFHeuristicScore
	for i := range results.Heuristics {
		if results.Heuristics[i].ID == structs.HeuristicSuspiciousSyscalls {
			result = &results.Heuristics[i]
			break
		}
	}
	if result == nil {
		return nil
	}
	class, supported := syscallArchitectures[binary.Architecture]
	if !supported || (class != "" && binary.Class != class) {
		result.Evidence = []string{fmt.Sprintf("Not evaluated: unsupported architecture/class %s/%s.", binary.Architecture, binary.Class)}
		return nil
	}
	directSupported := (binary.Architecture == "EM_X86_64" && binary.Class == "ELFCLASS64") || (binary.Architecture == "EM_386" && binary.Class == "ELFCLASS32")
	isI386 := binary.Architecture == "EM_386"

	// Een native objdump op x86_64 kent niet noodzakelijk andere ELF-architecturen.
	// Probeer eerst geïnstalleerde cross-objdump-varianten; dwing geen installatie af.
	tools := map[string][]string{
		"EM_386":    {"objdump"},
		"EM_X86_64": {"objdump"},
		"EM_ARM":    {"arm-linux-gnueabihf-objdump", "arm-linux-gnueabi-objdump", "arm-none-eabi-objdump", "objdump"},
		"EM_AARCH64": {"aarch64-linux-gnu-objdump", "objdump"},
		"EM_MIPS":   {"mips-linux-gnu-objdump", "mipsel-linux-gnu-objdump", "mips64-linux-gnuabi64-objdump", "mips64el-linux-gnuabi64-objdump", "objdump"},
		"EM_PPC":    {"powerpc-linux-gnu-objdump", "powerpc64-linux-gnu-objdump", "objdump"},
		"EM_SH":     {"sh4-linux-gnu-objdump", "sh-linux-gnu-objdump", "objdump"},
	}
	var output []byte
	var toolUsed string
	var errors []string
	for _, name := range tools[binary.Architecture] {
		tool, lookupErr := exec.LookPath(name)
		if lookupErr != nil {
			continue
		}
		args := []string{"-w", "-d"}
		if binary.Architecture == "EM_386" || directSupported {
			args = append(args, "-M", "intel")
		}
		args = append(args, "--", binary.Path)
		data, disErr := exec.Command(tool, args...).CombinedOutput()
		if disErr != nil {
			errors = append(errors, fmt.Sprintf("%s: %v: %s", name, disErr, strings.TrimSpace(string(data))))
			continue
		}
		output, toolUsed = data, name
		break
	}
	if toolUsed == "" {
		result.Evidence = []string{fmt.Sprintf("Not evaluated: no installed objdump can disassemble %s/%s (tried %s). %s", binary.Architecture, binary.Class, strings.Join(tools[binary.Architecture], ", "), strings.Join(errors, "; "))}
		return nil
	}

	byNumber := make(map[uint64]syscallCandidate, len(syscallCandidates))
	byName := make(map[string]syscallCandidate, len(syscallCandidates))
	for _, candidate := range syscallCandidates {
		if !isI386 {
			byNumber[candidate.number] = candidate
		}
		byName[candidate.name] = candidate
	}
	if isI386 {
		// Linux i386 gebruikt andere syscallnummers dan x86-64.
		for number, name := range map[uint64]string{
			2: "fork", 11: "execve", 15: "chmod", 90: "mmap",
			120: "clone", 125: "mprotect", 192: "mmap", 295: "openat",
			301: "unlinkat", 358: "execveat", 359: "socket",
			362: "connect", 369: "sendto", 371: "recvfrom",
		} {
			byNumber[number] = byName[name]
		}
	}
	found := make(map[string][]string)
	wrappers := make(map[string][]string)
	var pending uint64
	var known bool
	var distance, decoded, unresolved int
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), ">:") {
			known = false
		}
		match := objdumpInstruction.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		address := match[1]
		mnemonic := strings.ToLower(match[2])
		instruction := strings.ToLower(strings.TrimSpace(match[2] + " " + match[3]))
		if i := strings.Index(instruction, "#"); i >= 0 {
			instruction = strings.TrimSpace(instruction[:i])
		}
		decoded++
		if isCallInstruction(mnemonic) {
			for name := range byName {
				if strings.Contains(instruction, "<"+name+"@plt>") {
					wrappers[name] = append(wrappers[name], "0x"+address)
				}
			}
		}
		if !directSupported {
			continue
		}
		isSyscall := instruction == "syscall"
		if isI386 {
			isSyscall = instruction == "int 0x80" || instruction == "int 80h" || instruction == "sysenter"
		}
		if isSyscall {
			if known && distance <= 6 {
				if isI386 && pending == 102 {
					// socketcall multiplexeert netwerkcalls: zonder EBX weten we niet welke.
					unresolved++
				} else if rule, ok := byNumber[pending]; ok {
					found[rule.name] = append(found[rule.name], "0x"+address)
				}
			} else {
				unresolved++
			}
			known = false
			continue
		}
		if isCallInstruction(mnemonic) || strings.HasPrefix(mnemonic, "j") || strings.HasPrefix(mnemonic, "ret") {
			known = false
			continue
		}
		parts := strings.FieldsFunc(instruction, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		if len(parts) >= 3 && (parts[0] == "mov" || parts[0] == "movabs") && (parts[1] == "eax" || parts[1] == "rax") {
			parsed, parseErr := strconv.ParseUint(parts[2], 0, 64)
			pending, known = parsed, parseErr == nil
			distance = 0
			continue
		}
		if len(parts) >= 3 && parts[0] == "xor" && (parts[1] == "eax" || parts[1] == "rax") && parts[1] == parts[2] {
			pending, known, distance = 0, true, 0
			continue
		}
		if len(parts) >= 2 && (parts[1] == "eax" || parts[1] == "rax" || parts[1] == "ax" || parts[1] == "al" || parts[1] == "ah") {
			known = false
		}
		distance++
	}
	if decoded == 0 {
		result.Evidence = []string{"Not evaluated: objdump produced no disassembled instructions (possibly a sectionless binary)."}
		return nil
	}
	if !directSupported && len(wrappers) == 0 {
		result.Evidence = []string{fmt.Sprintf("Not evaluated: no direct calls to watched PLT wrappers found for %s; direct syscall decoding is not implemented for this architecture.", binary.Architecture)}
		return nil
	}

	result.Evaluated = true
	result.Unit = "distinct statically identified calls"
	unique := make(map[string]bool)
	for name := range found {
		unique[name] = true
	}
	for name := range wrappers {
		unique[name] = true
	}
	result.Value = float64(len(unique))

	categories := make(map[string]bool)
	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rule := byName[name]
		categories[rule.category] = true
		result.Evidence = append(result.Evidence, fmt.Sprintf("Direct syscall: %s (%s), call sites: %s", name, rule.category, strings.Join(found[name], ", ")))
	}
	names = names[:0]
	for name := range wrappers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rule := byName[name]
		categories[rule.category] = true
		result.Evidence = append(result.Evidence, fmt.Sprintf("Library wrapper call: %s (%s), call sites: %s", name, rule.category, strings.Join(wrappers[name], ", ")))
	}
	result.Triggered = categories["network"] && categories["process"]
	if result.Triggered {
		result.Evidence = append(result.Evidence, "Review: network and process calls both occur in this file; their relationship is not established.")
	}
	if !directSupported {
		result.Evidence = append(result.Evidence, "Partial measurement: direct syscalls are not decoded for this architecture; absence of a wrapper call does not mean absence of a syscall.")
	}
	if unresolved > 0 {
		result.Evidence = append(result.Evidence, fmt.Sprintf("Unresolved syscall instructions: %d (number not safely determined)", unresolved))
	}
	for _, symbol := range binary.ImportedSymbols {
		name := strings.TrimPrefix(symbol.Name, "__libc_")
		if rule, ok := byName[name]; ok {
			result.Evidence = append(result.Evidence, fmt.Sprintf("Imported wrapper candidate: %s (%s); import alone does not prove a call", symbol.Name, rule.category))
		}
	}
	if len(result.Evidence) == 0 {
		result.Evidence = []string{"No watched syscall number resolved; dynamic or indirect calls may be missed."}
	}
	return nil
}
