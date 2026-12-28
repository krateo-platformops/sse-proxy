package main

// GET /audit reads the current names of the outcome and of the object, and the older ones for rows that have only those.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// auditNames: the field of the answer, the current attribute, the older one.
var auditNames = [][3]string{
	{"outcome", "krateo.audit.outcome", "outcome"},
	{"resourceGroup", "krateo.audit.object_ref.api_group", "k8s.resource.group"},
	{"resourceVersion", "krateo.audit.object_ref.api_version", "k8s.resource.version"},
	{"resource", "krateo.audit.object_ref.resource", "k8s.resource.resource"},
	{"resourceName", "krateo.audit.object_ref.name", "k8s.resource.name"},
}

// TestAuditSQL_CurrentNameFirst needs no ClickHouse: each of the five columns takes the current name when it has a value, else the older one.
func TestAuditSQL_CurrentNameFirst(t *testing.T) {
	columns := map[string]string{}
	for _, line := range strings.Split(auditSQLTemplate[:strings.Index(auditSQLTemplate, "FROM krateo_audit")], "\n") {
		if m := auditAliasRe.FindStringSubmatchIndex(line); m != nil {
			columns[line[m[2]:m[3]]] = strings.TrimSpace(line[:m[0]])
		}
	}
	for _, n := range auditNames {
		want := fmt.Sprintf("if(LogAttributes['%[1]s'] != '', LogAttributes['%[1]s'], LogAttributes['%[2]s'])", n[1], n[2])
		if columns[n[0]] != want {
			t.Errorf("%s is %q, want %q", n[0], columns[n[0]], want)
		}
	}
}

// TestAuditOutcome_IsDescribed: the OpenAPI document names the four values and says when the field is empty.
func TestAuditOutcome_IsDescribed(t *testing.T) {
	schemas := openAPISpec(t)["components"].(map[string]any)["schemas"].(map[string]any)
	outcome := schemas["AuditRecord"].(map[string]any)["properties"].(map[string]any)["outcome"].(map[string]any)
	text, _ := outcome["description"].(string)
	for _, word := range []string{"success", "failure", "denied", "unknown", "Empty"} {
		if !strings.Contains(text, word) {
			t.Errorf("the description of outcome does not say %q: %q", word, text)
		}
	}
}

// auditNameRow is one stored record and the five fields /audit must answer with, in the order of auditNames.
type auditNameRow struct {
	label string
	attrs map[string]string
	want  [5]string
}

// bothNames returns the record's attributes with the older names beside the current ones, as the audit library writes them.
func bothNames(attrs map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range attrs {
		out[k] = v
	}
	for _, n := range auditNames {
		if v := attrs[n[1]]; v != "" && v != "unknown" {
			out[n[2]] = v
		}
	}
	return out
}

func object(outcome, group, version, resource, name string, more map[string]string) map[string]string {
	out := map[string]string{}
	for i, v := range []string{outcome, group, version, resource, name} {
		if v != "" {
			out[auditNames[i][1]] = v
		}
	}
	for k, v := range more {
		out[k] = v
	}
	return out
}

func auditNameRows() []auditNameRow {
	secret := [5]string{"success", "", "v1", "secrets", "example-clientconfig"}
	deployment := [5]string{"success", "apps", "v1", "deployments", "example"}
	make5 := func(w [5]string, more map[string]string) map[string]string {
		return object(w[0], w[1], w[2], w[3], w[4], more)
	}
	with := func(w [5]string, outcome string) [5]string { w[0] = outcome; return w }
	older := map[string]string{}
	for i, n := range auditNames {
		older[n[2]] = deployment[i]
	}
	differ := make5(deployment, nil)
	for _, n := range auditNames {
		differ[n[2]] = "older-value"
	}
	emptyCurrent := map[string]string{}
	for i, n := range auditNames {
		emptyCurrent[n[1]] = ""
		emptyCurrent[n[2]] = deployment[i]
	}
	return []auditNameRow{
		// One record of each kind of writer.
		{"request", bothNames(make5(secret, map[string]string{"krateo.action": "authn.username.check"})), secret},
		{"action", bothNames(make5(deployment, map[string]string{"krateo.action": "tool.k8s.create"})), deployment},
		{"controller", bothNames(make5(with(deployment, "failure"), map[string]string{"krateo.action": "helm.upgrade"})), with(deployment, "failure")},
		{"gateway", map[string]string{"krateo.action": "gateway.llm", "krateo.audit.outcome": "denied", "server.address": "models.example"}, [5]string{"denied"}},
		{"privileged-access", make5(deployment, map[string]string{"krateo.action": "pam.request"}), deployment},
		{"identity-provider", bothNames(map[string]string{"krateo.action": "idp.login", "krateo.audit.outcome": "failure"}), [5]string{"failure"}},
		// The names one by one.
		{"older-only", older, deployment},
		{"both-differ", differ, deployment},
		{"current-is-empty", emptyCurrent, deployment},
		{"unknown", bothNames(make5(with(deployment, "unknown"), map[string]string{"krateo.audit.record_phase": "result"})), with(deployment, "unknown")},
		{"intent", bothNames(make5(with(deployment, ""), map[string]string{"krateo.audit.record_phase": "intent"})), with(deployment, "")},
		// A record with the current name of the outcome and only older names of the object: each field is read on its own.
		{"mixed", map[string]string{"krateo.audit.outcome": "success", "k8s.resource.resource": "pods", "k8s.resource.name": "web-0"}, [5]string{"success", "", "", "pods", "web-0"}},
	}
}

// The rows from a real ClickHouse. Skipped unless CH_TEST_URL is set (see namespace_since_clickhouse_test.go).
func TestAuditNamesClickHouse(t *testing.T) {
	base := chURL(t)
	chReset(t, base)
	rows := auditNameRows()
	for _, r := range rows {
		pairs := []string{"'event.name','audit'", fmt.Sprintf("'user.name','%s'", r.label)}
		for k, v := range r.attrs {
			pairs = append(pairs, fmt.Sprintf("'%s','%s'", k, v))
		}
		sort.Strings(pairs)
		chExec(t, base, fmt.Sprintf("INSERT INTO krateo_audit (Timestamp, ServiceName, Body, LogAttributes) VALUES (now64(9), 'a', '', map(%s))", strings.Join(pairs, ",")))
	}
	q, params, err := buildAuditQuery(url.Values{}, &nsScope{allowAll: true}, 0)
	if err != nil {
		t.Fatal(err)
	}
	records, err := queryAuditRecords(context.Background(), http.DefaultClient, config{clickhouseURL: base, clickhouseUser: "default"}, q, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != len(rows) {
		t.Fatalf("%d records, want %d", len(records), len(rows))
	}
	got := map[string][5]string{}
	for _, r := range records {
		got[r.User] = [5]string{r.Outcome, r.ResourceGroup, r.ResourceVersion, r.Resource, r.ResourceName}
	}
	for _, r := range rows {
		t.Run(r.label, func(t *testing.T) {
			if got[r.label] != r.want {
				t.Errorf("outcome, group, version, resource, name = %q, want %q", got[r.label], r.want)
			}
		})
	}
}
