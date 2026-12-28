// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package cfexpr

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fabriziosalmi/flareover/internal/ir"
)

// HeaderOp is one operation of a Cloudflare header transform rule.
type HeaderOp struct {
	Name, Op, Value string
}

// HeaderOps reads the operations of a header transform rule, for both the
// classifier and the plan builder (classify ⟺ generate), sorted by name. It
// returns why the rule cannot be reproduced literally when any operation
// cannot, so a rule is generated whole or not at all:
//   - a value computed by an expression (ip.src, a header of the request) is
//     not a literal: writing the "value" field, empty there, would send an
//     empty header;
//   - a value with a backslash: the Caddyfile lexer gives it its own meaning
//     before \", \{ and \}, the escapes the renderer needs;
//   - a name that is not an HTTP token, or an operation the phase does not
//     have: a request header is set or removed (Cloudflare has no add for
//     it), a response header is set, added or removed.
//
// No operation is returned with a reason.
func HeaderOps(params map[string]any, request bool) ([]HeaderOp, string) {
	headers, ok := params["headers"].(map[string]any)
	if !ok || len(headers) == 0 {
		return nil, "the rule has no header operations"
	}
	var ops []HeaderOp
	for name, raw := range headers {
		spec, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Sprintf("header %q has no operation", name)
		}
		if !ir.IsHeaderToken(name) {
			return nil, fmt.Sprintf("header name %q is not an HTTP token", name)
		}
		op, _ := spec["operation"].(string)
		if op == "" {
			op = "set"
		}
		switch op {
		case "remove":
			ops = append(ops, HeaderOp{Name: name, Op: op})
			continue
		case "set":
		case "add":
			if request {
				return nil, fmt.Sprintf("header %q operation add does not exist for request headers", name)
			}
		default:
			return nil, fmt.Sprintf("header %q operation %q has no Caddy equivalent", name, op)
		}
		if _, dyn := spec["expression"]; dyn {
			return nil, fmt.Sprintf("header %q takes its value from a Cloudflare expression, not a literal", name)
		}
		val, ok := spec["value"].(string)
		if !ok {
			return nil, fmt.Sprintf("header %q has no literal value", name)
		}
		if strings.Contains(val, `\`) {
			return nil, fmt.Sprintf("header %q value holds a backslash, which the Caddyfile does not carry literally", name)
		}
		ops = append(ops, HeaderOp{Name: name, Op: op, Value: val})
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Name < ops[j].Name })
	return ops, ""
}
