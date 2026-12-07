package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

var (
	wafIDPattern           = regexp.MustCompile(`\[id "([0-9]+)"\]`)
	wafMessagePattern      = regexp.MustCompile(`\[msg "([^"]+)"\]`)
	wafHostPattern         = regexp.MustCompile(`server: ([^,]+)`)
	wafFallbackHostPattern = regexp.MustCompile(`\[hostname "([^"]+)"\]`)
	wafURIPattern          = regexp.MustCompile(`\[uri "([^"]+)"\]`)
	wafUniquePattern       = regexp.MustCompile(`\[unique_id "([^"]+)"\]`)
	wafClientPattern       = regexp.MustCompile(`client: ([^, ]+)`)
	wafRequestPattern      = regexp.MustCompile(`request: "[A-Z]+ ([^ ]+) HTTP/[^"]+"`)
	wafIndexPattern        = regexp.MustCompile(`^(\S+) (\S+) - \[([^\]]+)\] "([A-Z]+) ([^ ]+) [^"]+" ([0-9]{3}) .*? (/var/log/modsecurity/audit/\S+) [0-9]+`)
)

func collectWAFEvents() []model.WAFEvent {
	values := []model.WAFEvent{}
	if raw, err := commandOutput(5*time.Second, "tail", "-n", "500", "/var/log/modsecurity/audit-index.log"); err == nil || len(raw) > 0 {
		values = append(values, parseWAFAuditIndex(string(raw))...)
	}
	if raw, err := commandOutput(5*time.Second, "tail", "-n", "5000", "/var/log/nginx/error.log"); err == nil || len(raw) > 0 {
		values = mergeWAFEvents(values, parseWAFEvents(string(raw)))
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Time.After(values[j].Time) })
	if len(values) > 100 {
		values = values[:100]
	}
	return values
}

func mergeWAFEvents(primary, fallback []model.WAFEvent) []model.WAFEvent {
	seen := map[string]bool{}
	result := make([]model.WAFEvent, 0, len(primary)+len(fallback))
	for _, group := range [][]model.WAFEvent{primary, fallback} {
		for _, event := range group {
			if !seen[event.ID] {
				seen[event.ID] = true
				result = append(result, event)
			}
		}
	}
	return result
}

func parseWAFAuditIndex(raw string) []model.WAFEvent {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	values := []model.WAFEvent{}
	seen := map[string]bool{}
	for index := len(lines) - 1; index >= 0 && len(values) < 100; index-- {
		match := wafIndexPattern.FindStringSubmatch(lines[index])
		if len(match) != 8 {
			continue
		}
		content, err := os.ReadFile(match[7])
		if err != nil {
			continue
		}
		ruleIDs := []int{}
		messages := []string{}
		blocked := strings.Contains(string(content), "Access denied with code")
		for _, line := range strings.Split(string(content), "\n") {
			if !strings.Contains(line, "ModSecurity:") {
				continue
			}
			idText := firstMatch(wafIDPattern, line)
			if idText == "" {
				continue
			}
			id, _ := strconv.Atoi(idText)
			if id != 949110 && id != 949111 && id != 980170 && !containsInt(ruleIDs, id) {
				ruleIDs = append(ruleIDs, id)
			}
			if message := firstMatch(wafMessagePattern, line); message != "" && !strings.Contains(message, "Anomaly Score Exceeded") && !containsString(messages, message) && len(messages) < 4 {
				messages = append(messages, message)
			}
		}
		if len(ruleIDs) == 0 && !blocked {
			continue
		}
		unique := firstMatch(wafUniquePattern, string(content))
		if unique == "" {
			unique = filepath.Base(match[7])
		}
		if seen[unique] {
			continue
		}
		when, _ := time.Parse("02/Jan/2006:15:04:05 -0700", match[3])
		sort.Ints(ruleIDs)
		seen[unique] = true
		values = append(values, model.WAFEvent{ID: unique, Time: when, Blocked: blocked, Host: match[1], URI: match[5], ClientIP: match[2], RuleIDs: ruleIDs, Messages: messages})
	}
	return values
}

func parseWAFEvents(raw string) []model.WAFEvent {
	values := map[string]*model.WAFEvent{}
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, "ModSecurity:") {
			continue
		}
		unique := firstMatch(wafUniquePattern, line)
		if unique == "" {
			continue
		}
		event := values[unique]
		if event == nil {
			when, _ := time.ParseInLocation("2006/01/02 15:04:05", firstN(line, 19), time.Local)
			host := firstMatch(wafHostPattern, line)
			if host == "" {
				host = firstMatch(wafFallbackHostPattern, line)
			}
			uri := firstMatch(wafRequestPattern, line)
			if uri == "" {
				uri = firstMatch(wafURIPattern, line)
			}
			event = &model.WAFEvent{ID: unique, Time: when, Host: host, URI: uri, ClientIP: firstMatch(wafClientPattern, line), RuleIDs: []int{}, Messages: []string{}}
			values[unique] = event
		}
		if strings.Contains(line, "Access denied with code") {
			event.Blocked = true
		}
		if idText := firstMatch(wafIDPattern, line); idText != "" {
			id, _ := strconv.Atoi(idText)
			if id != 949110 && id != 949111 && id != 980170 && !containsInt(event.RuleIDs, id) {
				event.RuleIDs = append(event.RuleIDs, id)
			}
		}
		if message := firstMatch(wafMessagePattern, line); message != "" && !strings.Contains(message, "Anomaly Score Exceeded") && !containsString(event.Messages, message) && len(event.Messages) < 4 {
			event.Messages = append(event.Messages, message)
		}
	}
	result := make([]model.WAFEvent, 0, len(values))
	for _, event := range values {
		if event.Blocked && len(event.Messages) == 0 {
			event.Messages = append(event.Messages, "Inbound anomaly score threshold exceeded")
		}
		if len(event.RuleIDs) > 0 || event.Blocked {
			sort.Ints(event.RuleIDs)
			result = append(result, *event)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Time.After(result[j].Time) })
	if len(result) > 100 {
		result = result[:100]
	}
	return result
}

func firstMatch(pattern *regexp.Regexp, value string) string {
	match := pattern.FindStringSubmatch(value)
	if len(match) == 2 {
		return match[1]
	}
	return ""
}
func firstN(value string, size int) string {
	if len(value) < size {
		return value
	}
	return value[:size]
}
func containsInt(values []int, target int) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
