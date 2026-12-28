// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package cfexpr

import "testing"

func TestHeaderOpsAreLiteralOrRefused(t *testing.T) {
	h := func(specs map[string]any) map[string]any { return map[string]any{"headers": specs} }
	ops, why := HeaderOps(h(map[string]any{
		"X-B": map[string]any{"operation": "remove"},
		"X-A": map[string]any{"operation": "set", "value": "{env.HOME}"},
	}), true)
	if why != "" || len(ops) != 2 || ops[0] != (HeaderOp{"X-A", "set", "{env.HOME}"}) || ops[1] != (HeaderOp{"X-B", "remove", ""}) {
		t.Fatalf("literal ops = %+v, %q", ops, why)
	}
	if _, why := HeaderOps(h(map[string]any{"X-A": map[string]any{"operation": "add", "value": "v"}}), false); why != "" {
		t.Errorf("add on a response header was refused: %s", why)
	}
	for name, c := range map[string]struct {
		specs   map[string]any
		request bool
	}{
		"dynamic value":        {map[string]any{"X-IP": map[string]any{"operation": "set", "expression": "ip.src"}}, true},
		"expression and value": {map[string]any{"X-IP": map[string]any{"operation": "set", "expression": "ip.src", "value": "x"}}, true},
		"backslash":            {map[string]any{"X-A": map[string]any{"operation": "set", "value": `a\b`}}, false},
		"add on a request":     {map[string]any{"X-A": map[string]any{"operation": "add", "value": "v"}}, true},
		"unknown operation":    {map[string]any{"X-A": map[string]any{"operation": "append", "value": "v"}}, false},
		"name not a token":     {map[string]any{"X A": map[string]any{"operation": "set", "value": "v"}}, false},
		"no literal value":     {map[string]any{"X-A": map[string]any{"operation": "set"}}, false},
		"one bad op of three":  {map[string]any{"X-A": map[string]any{"operation": "remove"}, "X-B": map[string]any{"operation": "set", "value": "v"}, "X-C": map[string]any{"operation": "set", "expression": "http.host"}}, true},
	} {
		if ops, why := HeaderOps(h(c.specs), c.request); why == "" || ops != nil {
			t.Errorf("%s: accepted as %+v (%q)", name, ops, why)
		}
	}
}
