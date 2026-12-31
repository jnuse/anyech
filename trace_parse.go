package main

// Parsing helpers for the trace-log settings.

import (
	"fmt"
	"strconv"
	"strings"
)

// parseByteSize parses "64MB", "1GB", "524288" into bytes. Binary suffixes
// (KB/MB/GB) are multiples of 1024, matching how the log rotation elsewhere in
// the project is described.
func parseByteSize(s string) (int64, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("empty value")
	}
	lower := strings.ToLower(trimmed)
	mult := int64(1)
	switch {
	case strings.HasSuffix(lower, "kb"):
		mult, lower = 1<<10, strings.TrimSuffix(lower, "kb")
	case strings.HasSuffix(lower, "mb"):
		mult, lower = 1<<20, strings.TrimSuffix(lower, "mb")
	case strings.HasSuffix(lower, "gb"):
		mult, lower = 1<<30, strings.TrimSuffix(lower, "gb")
	case strings.HasSuffix(lower, "b"):
		lower = strings.TrimSuffix(lower, "b")
	}
	lower = strings.TrimSpace(lower)
	n, err := strconv.ParseInt(lower, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("expected a size such as 64MB, got %q", s)
	}
	if n <= 0 {
		return 0, fmt.Errorf("must be positive, got %q", s)
	}
	if n > (1<<62)/mult {
		return 0, fmt.Errorf("size %q is too large", s)
	}
	return n * mult, nil
}

// validTraceCategories is the closed set accepted by trace-log-categories.
var validTraceCategories = map[string]bool{
	"all":             true,
	traceCatHTTP:      true,
	traceCatUpstream:  true,
	traceCatECH:       true,
	traceCatReload:    true,
	traceCatRuntime:   true,
	traceCatHealth:    true,
	traceCatLifecycle: true,
}

// parseTraceCategories turns "all" or "http,upstream" into a lookup set. An
// unknown name is an error rather than being ignored, so a typo cannot silently
// produce an empty trace.
func parseTraceCategories(s string) (map[string]bool, error) {
	out := make(map[string]bool)
	for _, part := range splitList(s) {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		if !validTraceCategories[name] {
			names := make([]string, 0, len(validTraceCategories))
			for k := range validTraceCategories {
				names = append(names, k)
			}
			sortStrings(names)
			return nil, fmt.Errorf("trace-log-categories: unknown category %q (known: %s)", part, strings.Join(names, ", "))
		}
		out[name] = true
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("trace-log-categories must name at least one category")
	}
	return out, nil
}

// sortStrings is a tiny insertion sort used to keep error messages stable
// without importing sort in this file.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
