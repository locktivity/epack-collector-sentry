package sentry

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// itemCheck names what a list item lacks that the collector needs, or ""
// when it has everything. It reads the item as Sentry sent it, so a field
// Sentry left out is told apart from one it sent as false, 0, or "".
type itemCheck func(item map[string]json.RawMessage) string

// requireFields checks that each field is present and not null. A field is
// a key, a path of keys such as "flags/sso:linked", or a list's items such
// as "targets/*/targetIdentifier".
func requireFields(fields ...string) itemCheck {
	return func(item map[string]json.RawMessage) string {
		for _, field := range fields {
			if !present(item, strings.Split(field, "/")) {
				return "lists an item with no " + field
			}
		}
		return ""
	}
}

// allOf runs each check in turn and returns the first problem.
func allOf(checks ...itemCheck) itemCheck {
	return func(item map[string]json.RawMessage) string {
		for _, check := range checks {
			if problem := check(item); problem != "" {
				return problem
			}
		}
		return ""
	}
}

// whenSet runs check on the object at key when the item sends one, and
// prefixes the problem with key.
func whenSet(key string, check itemCheck) itemCheck {
	return func(item map[string]json.RawMessage) string {
		raw, ok := item[key]
		if !ok || isNull(raw) {
			return ""
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil {
			return "lists an item whose " + key + " is not an object"
		}
		if problem := check(nested); problem != "" {
			return strings.Replace(problem, "with no ", "with no "+key+"/", 1)
		}
		return ""
	}
}

func present(item map[string]json.RawMessage, path []string) bool {
	raw, ok := item[path[0]]
	if !ok || isNull(raw) {
		return false
	}
	if len(path) == 1 {
		return true
	}
	if path[1] != "*" {
		var nested map[string]json.RawMessage
		return json.Unmarshal(raw, &nested) == nil && present(nested, path[1:])
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return false
	}
	for _, entry := range list {
		if len(path) == 2 {
			if isNull(entry) {
				return false
			}
			continue
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(entry, &nested) != nil || !present(nested, path[2:]) {
			return false
		}
	}
	return true
}

func isNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

// checkItems runs check on each item of one page of a list. A problem fails
// the read, with an error that names the call.
func checkItems(op string, resp *http.Response, page []json.RawMessage, check itemCheck) error {
	if check == nil {
		return nil
	}
	for _, raw := range page {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(raw, &item); err != nil {
			return componentsdk.ResponseError(resp, invalidResponse(op, "lists an item that is not an object"))
		}
		if problem := check(item); problem != "" {
			return componentsdk.ResponseError(resp, invalidResponse(op, problem))
		}
	}
	return nil
}

// checkMonitor needs a monitor's status, mute state and schedule, and each
// alert target's identifier. A crontab schedule is a string, and an interval
// schedule is a number and a unit.
func checkMonitor(item map[string]json.RawMessage) string {
	if problem := requireFields("id", "status", "isMuted", "config/schedule")(item); problem != "" {
		return problem
	}
	var config struct {
		Schedule json.RawMessage `json:"schedule"`
	}
	_ = json.Unmarshal(item["config"], &config)
	var interval []json.RawMessage
	if json.Unmarshal(config.Schedule, &interval) == nil && len(interval) != 2 {
		return "lists a monitor whose interval schedule is not a number and a unit"
	}
	return whenSet("alertRule", requireFields("targets", "targets/*/targetIdentifier"))(item)
}

// checkDetector needs a detector's type and workflows, and for a metric
// detector the time window of its query.
func checkDetector(item map[string]json.RawMessage) string {
	if problem := requireFields("id", "type", "workflowIds")(item); problem != "" {
		return problem
	}
	var detectorType string
	_ = json.Unmarshal(item["type"], &detectorType)
	if detectorType != "metric_issue" {
		return ""
	}
	var sources []json.RawMessage
	if json.Unmarshal(item["dataSources"], &sources) != nil || len(sources) == 0 {
		return "lists a metric detector with no dataSources"
	}
	return requireFields("dataSources/*/queryObj/snubaQuery/timeWindow")(item)
}

// checkMember needs a member's role, invitation and SSO link, and for a
// member who has joined, their account, whether it is active and whether it
// has 2FA. Sentry sends a null user only for an invitation that has not been
// accepted.
func checkMember(item map[string]json.RawMessage) string {
	if problem := requireFields("id", "orgRole", "pending", "flags/sso:linked")(item); problem != "" {
		return problem
	}
	var pending bool
	_ = json.Unmarshal(item["pending"], &pending)
	if !pending && !present(item, []string{"user"}) {
		return "lists a member who has joined with no user"
	}
	return whenSet("user", requireFields("isActive", "has2fa"))(item)
}

var (
	checkWorkflow = allOf(
		requireFields("id", "actionFilters", "actionFilters/*/actions"),
		whenSet("triggers", requireFields("actions")),
	)
	checkTeam            = requireFields("id", "slug", "memberCount", "projects")
	checkIntegration     = requireFields("id", "organizationIntegrationStatus")
	checkAppInstallation = requireFields("uuid", "status")
)
