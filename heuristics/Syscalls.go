package heuristics

import (
	"debug/elf"
	"encoding/binary"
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

// These are the architectures this heuristic can evaluate. The direct scanner reads
// executable PT_LOAD segments, so it also works when an ELF has no section table.
var syscallArchitectures = map[string]string{
	"EM_386":     "ELFCLASS32",
	"EM_X86_64":  "ELFCLASS64",
	"EM_PPC":     "ELFCLASS32",
	"EM_MIPS":    "", // MIPS has both 32-bit and 64-bit ELF files.
	"EM_ARM":     "ELFCLASS32",
	"EM_SH":      "ELFCLASS32",
	"EM_AARCH64": "ELFCLASS64",
}

func isCallInstruction(mnemonic string) bool {
	switch mnemonic {
	case "call", "callq", "bl", "blx", "jal", "jalr", "bctrl", "bsr", "jsr":
		return true
	}
	return false
}

type syscallCandidate struct {
	name     string
	category string
}

var watchedSyscalls = []syscallCandidate{
	{"socket", "network"},
	{"connect", "network"},
	{"sendto", "network"},
	{"recvfrom", "network"},
	{"fork", "process"},
	{"clone", "process"},
	{"execve", "process"},
	{"execveat", "process"},
	{"openat", "filesystem"},
	{"unlinkat", "filesystem"},
	{"chmod", "filesystem"},
	{"mmap", "memory"},
	{"mmap2", "memory"},
	{"mprotect", "memory"},
}

func syscallByName() map[string]syscallCandidate {
	out := make(map[string]syscallCandidate, len(watchedSyscalls))
	for _, candidate := range watchedSyscalls {
		out[candidate.name] = candidate
	}
	return out
}

// Linux syscall numbers differ by ABI. Keep this table small and explicit: only
// calls used by this heuristic are mapped. Values marked mmap2 are normalized to
// the memory category but remain visible in evidence.
func syscallTable(arch string, class string) map[uint64]string {
	switch arch {
	case "EM_X86_64":
		return map[uint64]string{
			41: "socket", 42: "connect", 44: "sendto", 45: "recvfrom",
			57: "fork", 56: "clone", 59: "execve", 322: "execveat",
			257: "openat", 263: "unlinkat", 90: "chmod", 9: "mmap", 10: "mprotect",
		}
	case "EM_386":
		return map[uint64]string{
			2: "fork", 11: "execve", 15: "chmod", 90: "mmap", 120: "clone", 125: "mprotect",
			192: "mmap2", 295: "openat", 301: "unlinkat", 358: "execveat",
			359: "socket", 362: "connect", 369: "sendto", 371: "recvfrom",
			102: "socketcall",
		}
	case "EM_AARCH64":
		return map[uint64]string{
			198: "socket", 203: "connect", 206: "sendto", 207: "recvfrom",
			220: "clone", 221: "execve", 281: "execveat", 56: "openat", 35: "unlinkat",
			90: "chmod", 222: "mmap", 226: "mprotect",
		}
	case "EM_ARM":
		return map[uint64]string{
			281: "socket", 283: "connect", 290: "sendto", 292: "recvfrom",
			2: "fork", 120: "clone", 11: "execve", 387: "execveat", 322: "openat", 328: "unlinkat",
			15: "chmod", 90: "mmap", 192: "mmap2", 125: "mprotect",
		}
	case "EM_MIPS":
		// O32 is the common 32-bit MIPS Linux ABI. For MIPS64/N64 the scanner will
		// still count syscall traps but may leave names unresolved unless the number
		// matches one of these common O32 values.
		return map[uint64]string{
			4183: "socket", 4170: "connect", 4180: "sendto", 4176: "recvfrom",
			4002: "fork", 4120: "clone", 4011: "execve", 4356: "execveat",
			4288: "openat", 4294: "unlinkat", 4015: "chmod", 4090: "mmap", 4210: "mmap2", 4125: "mprotect",
		}
	case "EM_PPC":
		return map[uint64]string{
			326: "socket", 328: "connect", 335: "sendto", 337: "recvfrom",
			2: "fork", 120: "clone", 11: "execve", 362: "execveat", 286: "openat", 292: "unlinkat",
			15: "chmod", 90: "mmap", 192: "mmap2", 125: "mprotect",
		}
	case "EM_SH":
		return map[uint64]string{
			281: "socket", 283: "connect", 290: "sendto", 292: "recvfrom",
			2: "fork", 120: "clone", 11: "execve", 387: "execveat", 322: "openat", 328: "unlinkat",
			15: "chmod", 90: "mmap", 192: "mmap2", 125: "mprotect",
		}
	}
	return nil
}

type syscallHit struct {
	name     string
	category string
	address  uint64
	kind     string
}

type scanReport struct {
	decodedInstructions int
	syscallInstructions int
	unresolved          int
	hits                []syscallHit
	notes               []string
}

func candidateForName(byName map[string]syscallCandidate, name string) (syscallCandidate, bool) {
	if name == "mmap2" {
		name = "mmap"
	}
	candidate, ok := byName[name]
	return candidate, ok
}

func addNumberHit(report *scanReport, byName map[string]syscallCandidate, table map[uint64]string, nr uint64, address uint64, kind string) {
	name, ok := table[nr]
	if !ok {
		report.unresolved++
		return
	}
	if name == "socketcall" {
		// i386 socketcall multiplexes network operations through EBX. If EBX is not
		// decoded safely, do not guess which network call it is.
		report.unresolved++
		return
	}
	candidate, ok := candidateForName(byName, name)
	if !ok {
		report.unresolved++
		return
	}
	report.hits = append(report.hits, syscallHit{name: name, category: candidate.category, address: address, kind: kind})
}

func readExecutableLoadSegments(path string) (*elf.File, []struct {
	addr uint64
	data []byte
}, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, nil, err
	}
	var segments []struct {
		addr uint64
		data []byte
	}
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_LOAD || prog.Filesz == 0 || prog.Flags&elf.PF_X == 0 {
			continue
		}
		data := make([]byte, prog.Filesz)
		if _, err := prog.ReadAt(data, 0); err != nil {
			continue
		}
		segments = append(segments, struct {
			addr uint64
			data []byte
		}{addr: prog.Vaddr, data: data})
	}
	return f, segments, nil
}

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

	byName := syscallByName()
	wrapperHits, wrapperEvidence, objdumpNotes := findWrapperCallsWithObjdump(binary, byName)
	directReport, err := scanDirectSyscallsFromSegments(binary, byName)
	if err != nil {
		result.Evidence = []string{fmt.Sprintf("Not evaluated: failed to scan executable PT_LOAD segments: %v", err)}
		return nil
	}

	unique := make(map[string]bool)
	categories := make(map[string]bool)
	for _, hit := range directReport.hits {
		unique[hit.name] = true
		categories[hit.category] = true
	}
	for name, candidate := range wrapperHits {
		unique[name] = true
		categories[candidate.category] = true
	}

	result.Evaluated = true
	result.Unit = "distinct statically identified calls"
	result.Value = float64(len(unique))

	groupedDirect := make(map[string][]string)
	for _, hit := range directReport.hits {
		groupedDirect[hit.name] = append(groupedDirect[hit.name], fmt.Sprintf("0x%x", hit.address))
	}
	var names []string
	for name := range groupedDirect {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		candidate, _ := candidateForName(byName, name)
		result.Evidence = append(result.Evidence, fmt.Sprintf("Direct syscall: %s (%s), call sites: %s", name, candidate.category, strings.Join(groupedDirect[name], ", ")))
	}
	result.Evidence = append(result.Evidence, wrapperEvidence...)

	result.Triggered = categories["network"] && categories["process"]
	if result.Triggered {
		result.Evidence = append(result.Evidence, "Review: network and process calls both occur in this file; their relationship is not established.")
	}
	if directReport.syscallInstructions > 0 && len(directReport.hits) == 0 {
		result.Evidence = append(result.Evidence, fmt.Sprintf("Direct syscall/trap instructions found but no watched syscall number was safely resolved: %d unresolved.", directReport.unresolved))
	}
	if directReport.decodedInstructions == 0 {
		result.Evidence = append(result.Evidence, "No executable PT_LOAD bytes decoded; sectionless binaries should normally still have loadable executable bytes.")
	}
	result.Evidence = append(result.Evidence, directReport.notes...)
	result.Evidence = append(result.Evidence, objdumpNotes...)
	if directReport.unresolved > 0 {
		result.Evidence = append(result.Evidence, fmt.Sprintf("Unresolved syscall instructions: %d (number not safely determined)", directReport.unresolved))
	}
	for _, symbol := range binary.ImportedSymbols {
		name := strings.TrimPrefix(symbol.Name, "__libc_")
		if rule, ok := byName[name]; ok {
			result.Evidence = append(result.Evidence, fmt.Sprintf("Imported wrapper candidate: %s (%s); import alone does not prove a call", symbol.Name, rule.category))
		}
	}
	if len(result.Evidence) == 0 {
		result.Evidence = []string{"No watched syscall number or wrapper call resolved; dynamic or indirect calls may be missed."}
	}
	return nil
}

func findWrapperCallsWithObjdump(binary structs.ELFBinary, byName map[string]syscallCandidate) (map[string]syscallCandidate, []string, []string) {
	tools := map[string][]string{
		"EM_386":     {"objdump"},
		"EM_X86_64":  {"objdump"},
		"EM_ARM":     {"arm-linux-gnueabihf-objdump", "arm-linux-gnueabi-objdump", "arm-none-eabi-objdump", "objdump"},
		"EM_AARCH64": {"aarch64-linux-gnu-objdump", "objdump"},
		"EM_MIPS":    {"mips-linux-gnu-objdump", "mipsel-linux-gnu-objdump", "mips64-linux-gnuabi64-objdump", "mips64el-linux-gnuabi64-objdump", "objdump"},
		"EM_PPC":     {"powerpc-linux-gnu-objdump", "powerpc64-linux-gnu-objdump", "objdump"},
		"EM_SH":      {"sh4-linux-gnu-objdump", "sh-linux-gnu-objdump", "objdump"},
	}
	wrappers := make(map[string]syscallCandidate)
	var notes []string
	var errors []string
	var output []byte
	var toolUsed string
	for _, name := range tools[binary.Architecture] {
		tool, lookupErr := exec.LookPath(name)
		if lookupErr != nil {
			continue
		}
		args := []string{"-w", "-d"}
		if binary.Architecture == "EM_386" || binary.Architecture == "EM_X86_64" {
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
		if len(errors) > 0 {
			notes = append(notes, fmt.Sprintf("Wrapper-call scan skipped: no working objdump for %s/%s; %s", binary.Architecture, binary.Class, strings.Join(errors, "; ")))
		} else {
			notes = append(notes, fmt.Sprintf("Wrapper-call scan skipped: no objdump variant found for %s/%s.", binary.Architecture, binary.Class))
		}
		return wrappers, nil, notes
	}

	callSites := make(map[string][]string)
	for _, line := range strings.Split(string(output), "\n") {
		match := objdumpInstruction.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		address := match[1]
		mnemonic := strings.ToLower(match[2])
		instruction := strings.ToLower(strings.TrimSpace(match[2] + " " + match[3]))
		if !isCallInstruction(mnemonic) {
			continue
		}
		for name, candidate := range byName {
			if strings.Contains(instruction, "<"+name+"@plt>") || strings.Contains(instruction, "<__libc_"+name+"@plt>") {
				wrappers[name] = candidate
				callSites[name] = append(callSites[name], "0x"+address)
			}
		}
	}

	var evidence []string
	var names []string
	for name := range callSites {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		candidate := byName[name]
		evidence = append(evidence, fmt.Sprintf("Library wrapper call: %s (%s), call sites: %s", name, candidate.category, strings.Join(callSites[name], ", ")))
	}
	if len(evidence) == 0 {
		notes = append(notes, fmt.Sprintf("Wrapper-call scan using %s found no direct calls to watched PLT wrappers.", toolUsed))
	}
	return wrappers, evidence, notes
}

func scanDirectSyscallsFromSegments(binary structs.ELFBinary, byName map[string]syscallCandidate) (scanReport, error) {
	f, segments, err := readExecutableLoadSegments(binary.Path)
	if err != nil {
		return scanReport{}, err
	}
	defer f.Close()
	if len(segments) == 0 {
		return scanReport{notes: []string{"No executable PT_LOAD segments found."}}, nil
	}
	table := syscallTable(binary.Architecture, binary.Class)
	report := scanReport{}
	for _, seg := range segments {
		switch binary.Architecture {
		case "EM_X86_64", "EM_386":
			scanX86(seg.data, seg.addr, binary.Architecture == "EM_386", byName, table, &report)
		case "EM_AARCH64":
			scanAArch64(seg.data, seg.addr, f.ByteOrder, byName, table, &report)
		case "EM_ARM":
			scanARM(seg.data, seg.addr, f.ByteOrder, byName, table, &report)
		case "EM_MIPS":
			scanMIPS(seg.data, seg.addr, f.ByteOrder, byName, table, &report)
		case "EM_PPC":
			scanPPC(seg.data, seg.addr, f.ByteOrder, byName, table, &report)
		case "EM_SH":
			scanSH(seg.data, seg.addr, f.ByteOrder, byName, table, &report)
		}
	}
	return report, nil
}

func scanX86(data []byte, base uint64, i386 bool, byName map[string]syscallCandidate, table map[uint64]string, report *scanReport) {
	for i := 0; i < len(data)-1; i++ {
		isSyscall := !i386 && data[i] == 0x0f && data[i+1] == 0x05
		if i386 {
			isSyscall = (data[i] == 0xcd && data[i+1] == 0x80) || (data[i] == 0x0f && data[i+1] == 0x34)
		}
		if !isSyscall {
			continue
		}
		report.syscallInstructions++
		report.decodedInstructions++
		addr := base + uint64(i)
		if nr, ok := findX86SyscallNumber(data, i); ok {
			addNumberHit(report, byName, table, nr, addr, "direct")
		} else {
			report.unresolved++
		}
	}
}

func findX86SyscallNumber(data []byte, syscallOffset int) (uint64, bool) {
	start := syscallOffset - 48
	if start < 0 {
		start = 0
	}
	for j := syscallOffset - 1; j >= start; j-- {
		// mov eax, imm32 / mov rax, imm32 after REX.W
		if data[j] == 0xb8 && j+4 < syscallOffset {
			return uint64(binary.LittleEndian.Uint32(data[j+1 : j+5])), true
		}
		if j > start && data[j-1] == 0x48 && data[j] == 0xc7 && j+5 < syscallOffset && data[j+1] == 0xc0 {
			return uint64(binary.LittleEndian.Uint32(data[j+2 : j+6])), true
		}
		// xor eax,eax / xor rax,rax
		if j+1 < syscallOffset && data[j] == 0x31 && data[j+1] == 0xc0 {
			return 0, true
		}
	}
	return 0, false
}

func scanAArch64(data []byte, base uint64, order binary.ByteOrder, byName map[string]syscallCandidate, table map[uint64]string, report *scanReport) {
	for i := 0; i+4 <= len(data); i += 4 {
		insn := order.Uint32(data[i : i+4])
		report.decodedInstructions++
		if (insn & 0xffe0001f) != 0xd4000001 { // svc #imm
			continue
		}
		report.syscallInstructions++
		addr := base + uint64(i)
		if nr, ok := findAArch64X8(data, i, order); ok {
			addNumberHit(report, byName, table, nr, addr, "direct")
		} else {
			report.unresolved++
		}
	}
}

func findAArch64X8(data []byte, svcOffset int, order binary.ByteOrder) (uint64, bool) {
	for j := svcOffset - 4; j >= 0 && j >= svcOffset-48; j -= 4 {
		insn := order.Uint32(data[j : j+4])
		if (insn&0x7f800000) == 0x52800000 && (insn&0x1f) == 8 { // movz w8/x8, #imm
			imm16 := (insn >> 5) & 0xffff
			hw := (insn >> 21) & 3
			return uint64(imm16) << (16 * hw), true
		}
	}
	return 0, false
}

func scanARM(data []byte, base uint64, order binary.ByteOrder, byName map[string]syscallCandidate, table map[uint64]string, report *scanReport) {
	// ARM mode, fixed-width instructions.
	for i := 0; i+4 <= len(data); i += 4 {
		insn := order.Uint32(data[i : i+4])
		report.decodedInstructions++
		if (insn & 0x0f000000) != 0x0f000000 { // svc/swi #imm24, any condition
			continue
		}
		report.syscallInstructions++
		addr := base + uint64(i)
		if nr, ok := findARMR7(data, i, order); ok {
			addNumberHit(report, byName, table, nr, addr, "direct")
		} else {
			report.unresolved++
		}
	}
	// Thumb SVC #imm8. This is best-effort because the scanner does not know code mode.
	for i := 0; i+2 <= len(data); i += 2 {
		if data[i+1] != 0xdf {
			continue
		}
		report.syscallInstructions++
		addr := base + uint64(i)
		if nr, ok := findThumbR7(data, i); ok {
			addNumberHit(report, byName, table, nr, addr, "direct-thumb")
		} else {
			report.unresolved++
		}
	}
}

func findARMR7(data []byte, svcOffset int, order binary.ByteOrder) (uint64, bool) {
	for j := svcOffset - 4; j >= 0 && j >= svcOffset-64; j -= 4 {
		insn := order.Uint32(data[j : j+4])
		// mov r7, #imm (ARM modified immediate)
		if (insn&0x0ff0f000) == 0x03a07000 {
			return uint64(decodeARMModifiedImmediate(insn)), true
		}
	}
	return 0, false
}

func decodeARMModifiedImmediate(insn uint32) uint32 {
	imm8 := insn & 0xff
	rot := ((insn >> 8) & 0xf) * 2
	return (imm8 >> rot) | (imm8 << (32 - rot))
}

func findThumbR7(data []byte, svcOffset int) (uint64, bool) {
	start := svcOffset - 24
	if start < 0 {
		start = 0
	}
	for j := svcOffset - 2; j >= start; j -= 2 {
		// movs r7, #imm8 encodes as imm8, 0x27 in little-endian Thumb.
		if j+1 < len(data) && data[j+1] == 0x27 {
			return uint64(data[j]), true
		}
	}
	return 0, false
}

func scanMIPS(data []byte, base uint64, order binary.ByteOrder, byName map[string]syscallCandidate, table map[uint64]string, report *scanReport) {
	for i := 0; i+4 <= len(data); i += 4 {
		insn := order.Uint32(data[i : i+4])
		report.decodedInstructions++
		if insn != 0x0000000c { // syscall
			continue
		}
		report.syscallInstructions++
		addr := base + uint64(i)
		if nr, ok := findMIPSV0(data, i, order); ok {
			addNumberHit(report, byName, table, nr, addr, "direct")
		} else {
			report.unresolved++
		}
	}
}

func findMIPSV0(data []byte, syscallOffset int, order binary.ByteOrder) (uint64, bool) {
	for j := syscallOffset - 4; j >= 0 && j >= syscallOffset-64; j -= 4 {
		insn := order.Uint32(data[j : j+4])
		op := insn >> 26
		rt := (insn >> 16) & 0x1f
		rs := (insn >> 21) & 0x1f
		imm := uint64(insn & 0xffff)
		if rt == 2 && rs == 0 && (op == 0x09 || op == 0x0d) { // addiu/ori v0,zero,imm
			return imm, true
		}
	}
	return 0, false
}

func scanPPC(data []byte, base uint64, order binary.ByteOrder, byName map[string]syscallCandidate, table map[uint64]string, report *scanReport) {
	for i := 0; i+4 <= len(data); i += 4 {
		insn := order.Uint32(data[i : i+4])
		report.decodedInstructions++
		if insn != 0x44000002 { // sc
			continue
		}
		report.syscallInstructions++
		addr := base + uint64(i)
		if nr, ok := findPPCR0(data, i, order); ok {
			addNumberHit(report, byName, table, nr, addr, "direct")
		} else {
			report.unresolved++
		}
	}
}

func findPPCR0(data []byte, scOffset int, order binary.ByteOrder) (uint64, bool) {
	for j := scOffset - 4; j >= 0 && j >= scOffset-64; j -= 4 {
		insn := order.Uint32(data[j : j+4])
		op := insn >> 26
		rt := (insn >> 21) & 0x1f
		ra := (insn >> 16) & 0x1f
		if op == 14 && rt == 0 && ra == 0 { // addi r0,0,imm == li r0,imm
			imm := int16(insn & 0xffff)
			if imm >= 0 {
				return uint64(imm), true
			}
		}
	}
	return 0, false
}

func scanSH(data []byte, base uint64, order binary.ByteOrder, byName map[string]syscallCandidate, table map[uint64]string, report *scanReport) {
	for i := 0; i+2 <= len(data); i += 2 {
		insn := order.Uint16(data[i : i+2])
		report.decodedInstructions++
		if (insn & 0xff00) != 0xc300 { // trapa #imm
			continue
		}
		report.syscallInstructions++
		addr := base + uint64(i)
		if nr, ok := findSHR3(data, i, order); ok {
			addNumberHit(report, byName, table, nr, addr, "direct")
		} else {
			report.unresolved++
		}
	}
}

func findSHR3(data []byte, trapOffset int, order binary.ByteOrder) (uint64, bool) {
	for j := trapOffset - 2; j >= 0 && j >= trapOffset-32; j -= 2 {
		insn := order.Uint16(data[j : j+2])
		// mov #imm,r3: 0xe3ii. Immediate is signed 8-bit, so this only covers
		// small syscall numbers. Larger numbers are often loaded through literals.
		if (insn & 0xff00) == 0xe300 {
			imm := int8(insn & 0xff)
			if imm >= 0 {
				return uint64(imm), true
			}
		}
	}
	return 0, false
}

// Kept for compatibility with the previous text-disassembly code path.
func parseUintAuto(s string) (uint64, bool) {
	parsed, err := strconv.ParseUint(s, 0, 64)
	return parsed, err == nil
}
