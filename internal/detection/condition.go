package detection

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxConditionLength = 4096
	maxConditionTokens = 512
	maxConditionDepth  = 32
	maxCountLiteral    = 10000
)

type condTokKind int

const (
	tokEOF condTokKind = iota
	tokLParen
	tokRParen
	tokComma
	tokAnd
	tokOr
	tokNot
	tokAll
	tokAny
	tokOf
	tokThem
	tokPatRef    // $pat_id
	tokPatPrefix // $prefix* (prefix may be "" for $*)
	tokPatCount  // #pat_id
	tokInt       // non-negative integer
	tokCmp       // >=, <=, ==, !=, >, <
)

type condToken struct {
	kind condTokKind
	text string
	num  int
}

func lexCondition(input string) ([]condToken, error) {
	if len(input) > maxConditionLength {
		return nil, fmt.Errorf("condition exceeds %d bytes", maxConditionLength)
	}
	tokens := make([]condToken, 0, 16)
	i := 0
	for i < len(input) {
		ch := input[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		if len(tokens) >= maxConditionTokens {
			return nil, fmt.Errorf("condition exceeds %d tokens", maxConditionTokens)
		}
		switch ch {
		case '(':
			tokens = append(tokens, condToken{kind: tokLParen, text: "("})
			i++
		case ')':
			tokens = append(tokens, condToken{kind: tokRParen, text: ")"})
			i++
		case ',':
			tokens = append(tokens, condToken{kind: tokComma, text: ","})
			i++
		case '$':
			start := i + 1
			j := start
			for j < len(input) && isIdentChar(input[j]) {
				j++
			}
			id := input[start:j]
			if j < len(input) && input[j] == '*' {
				tokens = append(tokens, condToken{kind: tokPatPrefix, text: id})
				i = j + 1
				continue
			}
			if id == "" {
				return nil, errors.New("empty pattern reference '$'")
			}
			tokens = append(tokens, condToken{kind: tokPatRef, text: id})
			i = j
		case '#':
			start := i + 1
			j := start
			for j < len(input) && isIdentChar(input[j]) {
				j++
			}
			id := input[start:j]
			if id == "" {
				return nil, errors.New("empty pattern count reference '#'")
			}
			tokens = append(tokens, condToken{kind: tokPatCount, text: id})
			i = j
		case '>', '<', '=', '!':
			if i+1 < len(input) && input[i+1] == '=' {
				op := input[i : i+2]
				tokens = append(tokens, condToken{kind: tokCmp, text: op})
				i += 2
				continue
			}
			if ch == '>' || ch == '<' {
				tokens = append(tokens, condToken{kind: tokCmp, text: string(ch)})
				i++
				continue
			}
			if ch == '=' {
				tokens = append(tokens, condToken{kind: tokCmp, text: "=="})
				i++
				continue
			}
			return nil, fmt.Errorf("unsupported operator %q in condition", string(ch))
		default:
			if ch >= '0' && ch <= '9' {
				j := i
				for j < len(input) && input[j] >= '0' && input[j] <= '9' {
					j++
				}
				if j < len(input) && isIdentChar(input[j]) {
					return nil, fmt.Errorf("invalid numeric token %q", input[i:j+1])
				}
				n, err := strconv.Atoi(input[i:j])
				if err != nil || n < 0 || n > maxCountLiteral {
					return nil, fmt.Errorf("integer literal %q out of range", input[i:j])
				}
				tokens = append(tokens, condToken{kind: tokInt, text: input[i:j], num: n})
				i = j
				continue
			}
			if unicode.IsLetter(rune(ch)) || ch == '_' {
				j := i
				for j < len(input) && isIdentChar(input[j]) {
					j++
				}
				word := input[i:j]
				switch strings.ToLower(word) {
				case "and":
					tokens = append(tokens, condToken{kind: tokAnd, text: word})
				case "or":
					tokens = append(tokens, condToken{kind: tokOr, text: word})
				case "not":
					tokens = append(tokens, condToken{kind: tokNot, text: word})
				case "all":
					tokens = append(tokens, condToken{kind: tokAll, text: word})
				case "any":
					tokens = append(tokens, condToken{kind: tokAny, text: word})
				case "of":
					tokens = append(tokens, condToken{kind: tokOf, text: word})
				case "them":
					tokens = append(tokens, condToken{kind: tokThem, text: word})
				default:
					return nil, fmt.Errorf("unsupported identifier %q in condition", word)
				}
				i = j
				continue
			}
			return nil, fmt.Errorf("unsupported character %q in condition", string(ch))
		}
	}
	tokens = append(tokens, condToken{kind: tokEOF})
	return tokens, nil
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func normalizePatternRefID(id string) string {
	return strings.TrimPrefix(strings.TrimSpace(id), "$")
}

type condEvalState struct {
	matchFn func(index int) bool
	countFn func(index int) int
}

type condNode interface {
	eval(state *condEvalState) bool
}

type condOrNode struct {
	children []condNode
}

func (n *condOrNode) eval(s *condEvalState) bool {
	for _, child := range n.children {
		if child.eval(s) {
			return true
		}
	}
	return false
}

type condAndNode struct {
	children []condNode
}

func (n *condAndNode) eval(s *condEvalState) bool {
	for _, child := range n.children {
		if !child.eval(s) {
			return false
		}
	}
	return true
}

type condNotNode struct {
	child condNode
}

func (n *condNotNode) eval(s *condEvalState) bool {
	return !n.child.eval(s)
}

type condPatNode struct {
	indices []int
}

func (n *condPatNode) eval(s *condEvalState) bool {
	for _, idx := range n.indices {
		if !s.matchFn(idx) {
			return false
		}
	}
	return len(n.indices) > 0
}

type condOfNode struct {
	required int // number of distinct patterns in indices that must match
	indices  []int
}

func (n *condOfNode) eval(s *condEvalState) bool {
	if n.required <= 0 {
		return true
	}
	matched := 0
	remaining := len(n.indices)
	for _, idx := range n.indices {
		if s.matchFn(idx) {
			matched++
			if matched >= n.required {
				return true
			}
		}
		remaining--
		if matched+remaining < n.required {
			return false
		}
	}
	return matched >= n.required
}

type condCountCmpNode struct {
	index int
	op    string
	rhs   int
}

func (n *condCountCmpNode) eval(s *condEvalState) bool {
	c := s.countFn(n.index)
	switch n.op {
	case ">=":
		return c >= n.rhs
	case ">":
		return c > n.rhs
	case "==":
		return c == n.rhs
	case "!=":
		return c != n.rhs
	case "<=":
		return c <= n.rhs
	case "<":
		return c < n.rhs
	default:
		return false
	}
}

type condParser struct {
	tokens   []condToken
	pos      int
	patterns []Pattern
}

func parseCondition(raw string, patterns []Pattern) (condNode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	tokens, err := lexCondition(trimmed)
	if err != nil {
		return nil, err
	}
	p := &condParser{tokens: tokens, patterns: patterns}
	root, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q in condition", p.peek().text)
	}
	return root, nil
}

func (p *condParser) peek() condToken {
	if p.pos >= len(p.tokens) {
		return condToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *condParser) next() condToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *condParser) parseOr(depth int) (condNode, error) {
	if depth > maxConditionDepth {
		return nil, fmt.Errorf("condition nesting depth exceeds %d", maxConditionDepth)
	}
	left, err := p.parseAnd(depth)
	if err != nil {
		return nil, err
	}
	children := []condNode{left}
	for p.peek().kind == tokOr {
		p.next()
		right, err := p.parseAnd(depth)
		if err != nil {
			return nil, err
		}
		children = append(children, right)
	}
	if len(children) == 1 {
		return children[0], nil
	}
	return &condOrNode{children: children}, nil
}

func (p *condParser) parseAnd(depth int) (condNode, error) {
	left, err := p.parseNot(depth)
	if err != nil {
		return nil, err
	}
	children := []condNode{left}
	for p.peek().kind == tokAnd {
		p.next()
		right, err := p.parseNot(depth)
		if err != nil {
			return nil, err
		}
		children = append(children, right)
	}
	if len(children) == 1 {
		return children[0], nil
	}
	return &condAndNode{children: children}, nil
}

func (p *condParser) parseNot(depth int) (condNode, error) {
	if depth > maxConditionDepth {
		return nil, fmt.Errorf("condition nesting depth exceeds %d", maxConditionDepth)
	}
	if p.peek().kind == tokNot {
		p.next()
		child, err := p.parseNot(depth + 1)
		if err != nil {
			return nil, err
		}
		return &condNotNode{child: child}, nil
	}
	return p.parsePrimary(depth)
}

func (p *condParser) parsePrimary(depth int) (condNode, error) {
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		p.next()
		inner, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, errors.New("unclosed '(' in condition")
		}
		p.next()
		return inner, nil

	case tokPatRef:
		p.next()
		indices := p.resolveExactPattern(tok.text)
		if len(indices) == 0 {
			return nil, fmt.Errorf("unknown pattern reference $%s", tok.text)
		}
		return &condPatNode{indices: indices}, nil

	case tokPatCount:
		p.next()
		indices := p.resolveExactPattern(tok.text)
		if len(indices) == 0 {
			return nil, fmt.Errorf("unknown pattern reference #%s", tok.text)
		}
		if len(indices) > 1 {
			return nil, fmt.Errorf("ambiguous duplicate pattern id #%s", tok.text)
		}
		cmpTok := p.next()
		if cmpTok.kind != tokCmp {
			return nil, fmt.Errorf("expected comparison operator after #%s", tok.text)
		}
		valTok := p.next()
		if valTok.kind != tokInt {
			return nil, fmt.Errorf("expected integer after #%s %s", tok.text, cmpTok.text)
		}
		return &condCountCmpNode{index: indices[0], op: cmpTok.text, rhs: valTok.num}, nil

	case tokAll, tokAny, tokInt:
		p.next()
		if p.peek().kind != tokOf {
			return nil, fmt.Errorf("expected 'of' after quantifier %q", tok.text)
		}
		p.next()
		indices, err := p.parseOfTargetSet()
		if err != nil {
			return nil, err
		}
		required := 1
		switch tok.kind {
		case tokAll:
			required = len(indices)
		case tokAny:
			required = 1
		case tokInt:
			if tok.num < 1 || tok.num > len(indices) {
				return nil, fmt.Errorf("quantifier %d of set with %d pattern(s) is out of bounds", tok.num, len(indices))
			}
			required = tok.num
		}
		return &condOfNode{required: required, indices: indices}, nil

	default:
		if tok.kind == tokEOF {
			return nil, errors.New("unexpected end of condition")
		}
		return nil, fmt.Errorf("unexpected token %q in condition", tok.text)
	}
}

func (p *condParser) parseOfTargetSet() ([]int, error) {
	if p.peek().kind == tokThem {
		p.next()
		return p.allPatternIndices(), nil
	}
	if p.peek().kind != tokLParen {
		return nil, errors.New("expected 'them' or '(' after 'of'")
	}
	p.next()
	if p.peek().kind == tokThem {
		p.next()
		if p.peek().kind != tokRParen {
			return nil, errors.New("expected ')' after '(them'")
		}
		p.next()
		return p.allPatternIndices(), nil
	}

	seen := make([]bool, len(p.patterns))
	indices := make([]int, 0, len(p.patterns))
	addIdx := func(idx int) {
		if !seen[idx] {
			seen[idx] = true
			indices = append(indices, idx)
		}
	}

	for {
		sel := p.next()
		switch sel.kind {
		case tokPatPrefix:
			matched := p.resolvePrefixPatterns(sel.text)
			if len(matched) == 0 {
				return nil, fmt.Errorf("wildcard $%s* matches no declared patterns", sel.text)
			}
			for _, idx := range matched {
				addIdx(idx)
			}
		case tokPatRef:
			matched := p.resolveExactPattern(sel.text)
			if len(matched) == 0 {
				return nil, fmt.Errorf("unknown pattern reference $%s", sel.text)
			}
			for _, idx := range matched {
				addIdx(idx)
			}
		default:
			return nil, fmt.Errorf("expected pattern wildcard ($prefix*) or reference ($id) inside 'of (...)', got %q", sel.text)
		}

		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		break
	}
	if p.peek().kind != tokRParen {
		return nil, errors.New("unclosed '(' in 'of (...)' group")
	}
	p.next()
	if len(indices) == 0 {
		return nil, errors.New("pattern group resolved to zero patterns")
	}
	return indices, nil
}

func (p *condParser) allPatternIndices() []int {
	out := make([]int, len(p.patterns))
	for i := range p.patterns {
		out[i] = i
	}
	return out
}

func (p *condParser) resolveExactPattern(id string) []int {
	var out []int
	for i, pat := range p.patterns {
		if normalizePatternRefID(pat.ID) == id {
			out = append(out, i)
		}
	}
	return out
}

func (p *condParser) resolvePrefixPatterns(prefix string) []int {
	var out []int
	for i, pat := range p.patterns {
		if strings.HasPrefix(normalizePatternRefID(pat.ID), prefix) {
			out = append(out, i)
		}
	}
	return out
}
