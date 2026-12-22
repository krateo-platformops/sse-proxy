package main

// Writes the example file the portal's helper is compared with: for each of the ten cases of the rule the
// namespaces as listed, the configured dates, what the scope gives, and the audit condition with the bound
// parameters written out as literals. Generated from the code, never by hand.
//
//	NAMESPACE_SINCE_EXAMPLES_OUT=/path/examples.json go test -run TestNamespaceSinceExamples

import (
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type exampleNS struct {
	Name              string `json:"name"`
	CreationTimestamp string `json:"creationTimestamp"`
}

type exampleCase struct {
	Case       string            `json:"case"`
	Input      []exampleNS       `json:"input"`
	Configured map[string]string `json:"configured"`
	Namespaces []string          `json:"namespaces"`
	Sinces     []int64           `json:"sinces"`
	MinSince   *int64            `json:"min_since"`
	Predicate  string            `json:"predicate"`
	Refused    string            `json:"refused,omitempty"`
}

// predicateLiteral is the audit condition with its bound parameters written out, as a caller that does not bind has to.
func predicateLiteral(params map[string]string) string {
	p := strings.TrimLeft(auditNamespaceFilter, "\n")
	p = strings.ReplaceAll(p, "{namespaces:Array(String)}", params["namespaces"])
	p = strings.ReplaceAll(p, "{sinces:Array(Int64)}", params["sinces"])
	p = strings.ReplaceAll(p, "{min_since:Int64}", params["min_since"])
	return p
}

func TestNamespaceSinceExamples(t *testing.T) {
	out := os.Getenv("NAMESPACE_SINCE_EXAMPLES_OUT")
	if out == "" {
		t.Skip("NAMESPACE_SINCE_EXAMPLES_OUT not set")
	}
	a := sinceT.Format(time.RFC3339)
	b := sinceT.Add(time.Hour).Format(time.RFC3339)
	one := map[string]string{"tenant-a": a}

	build := func(name string, created map[string]string, configured map[string]string) exampleCase {
		conf := map[string]int64{}
		for ns, v := range configured {
			tm, err := time.Parse(time.RFC3339, v)
			if err != nil {
				t.Fatal(err)
			}
			conf[ns] = tm.Unix()
		}
		scope := scopedFor(t, created, conf)
		ex := exampleCase{Case: name, Configured: configured, Namespaces: []string{}, Sinces: []int64{}}
		names := make([]string, 0, len(created))
		for n := range created {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			ex.Input = append(ex.Input, exampleNS{Name: n, CreationTimestamp: created[n]})
		}
		_, params, err := buildAuditQuery(url.Values{}, scope, 0)
		if err != nil {
			t.Fatal(err)
		}
		ex.Namespaces, ex.Sinces = scope.windows()
		m, _ := strconv.ParseInt(params["min_since"], 10, 64)
		ex.MinSince = &m
		ex.Predicate = predicateLiteral(params)
		return ex
	}

	var cases []exampleCase
	for _, n := range []string{
		"1 record one day before the creation",
		"2 record in the same second as the creation",
		"3 record 4 s before",
		"4 record 6 s before",
	} {
		cases = append(cases, build(n, one, nil))
	}
	all := exampleCase{Case: "5 caller with `all`", Input: []exampleNS{{Name: "tenant-a", CreationTimestamp: a}}, Namespaces: []string{}, Sinces: []int64{}}
	if q, p, err := buildAuditQuery(url.Values{}, &nsScope{allowAll: true}, 0); err != nil || strings.Contains(q, "arrayExists") || len(p) != 1 {
		t.Fatalf("an unrestricted caller gets no condition: %v %v", err, p)
	}
	cases = append(cases, all)
	cases = append(cases, build("6 two namespaces with different creation times", map[string]string{"tenant-a": a, "tenant-b": b}, nil))
	cases = append(cases, build("7 permitted namespace without a readable time", map[string]string{"tenant-a": a, "tenant-b": ""}, nil))
	cases = append(cases, build("8 configured date earlier than the creation", one, map[string]string{"tenant-a": sinceT.Add(-48 * time.Hour).Format(time.RFC3339)}))
	bad := `{"tenant-a":"yesterday"}`
	_, err := parseNamespaceSince(bad)
	if err == nil {
		t.Fatal("a malformed date must be refused")
	}
	cases = append(cases, exampleCase{Case: "9 configured date malformed", Input: []exampleNS{{Name: "tenant-a", CreationTimestamp: a}},
		Configured: map[string]string{"tenant-a": "yesterday"}, Namespaces: []string{}, Sinces: []int64{}, Refused: err.Error()})
	// 10: whatever namespace the caller names, the scope's own are the only ones in the condition.
	scope := scopedFor(t, one, nil)
	_, params, err := buildAuditQuery(url.Values{"auditNamespace": {"tenant-z"}, "namespace": {"tenant-z"}}, scope, 0)
	if err != nil {
		t.Fatal(err)
	}
	ten := exampleCase{Case: "10 a namespace filter chosen by the caller (auditNamespace)", Configured: nil}
	ten.Input = []exampleNS{{Name: "tenant-a", CreationTimestamp: a}}
	ten.Namespaces, ten.Sinces = scope.windows()
	m, _ := strconv.ParseInt(params["min_since"], 10, 64)
	ten.MinSince = &m
	ten.Predicate = predicateLiteral(params)
	cases = append(cases, ten)

	b2, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(b2, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
