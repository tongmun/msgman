package broker

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tangine/tangine/go/pkg/tangine"
	"github.com/tangine/tangstd/go/pkg/expression"
)

// subscriptionRule은 등록자의 선택 조건이다. 승인 주제 및 수신 대상은 이 조건보다 먼저 결정된다.
type subscriptionRule struct {
	Topic    string `json:"topic"`
	Tangdown string `json:"tangdown"`
}

func exactRules(raw json.RawMessage) bool {
	if raw == nil {
		return true
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(raw, &items) != nil || items == nil || len(items) > 32 {
		return false
	}
	for _, item := range items {
		if !exact(item, []string{"topic", "tangdown"}) {
			return false
		}
	}
	return true
}

func registrationRules(req frame) (map[string]string, error) {
	if len(req.SubscriptionRules) > 32 {
		return nil, invalid
	}
	rules := make(map[string]string, len(req.SubscriptionRules))
	total := 0
	for _, r := range req.SubscriptionRules {
		total += len(r.Tangdown)
		if total > 65536 || !slices.Contains(req.Subscribe, r.Topic) || rules[r.Topic] != "" {
			return nil, invalid
		}
		if _, err := compileSubscription(r.Tangdown); err != nil {
			return nil, invalid
		}
		rules[r.Topic] = r.Tangdown
	}
	return rules, nil
}

// 전체 Tangdown 컴파일러를 신뢰 경계 안에서 호출하지 않는다. 제한 문법의 모든 줄을
// 소비하고 고정된 비교 함수만 연결한다. 원문 속 이름으로 함수나 파일을 찾지 않는다.
var subscriptionLine = regexp.MustCompile("^- `([가-힣A-Za-z0-9_ -]{1,48})` (?:은|는) " +
	`\{value: 맥락\["(publisher|topic|kind|recipient|id|subject|occurred_at|payload)"\](?:\["([^"\\\x00-\x1f]{1,128})"\])?(?:, (target|key): "([^"\\\x00-\x1f]{1,256})")?\}` +
	" (?:을|를) 기준으로 하는 `비교`.`(Equals|IsTrue|HasKey)` 쓰는 규칙이다$")

type condition struct{ name, field, key, arg, fn string }

func compileSubscription(src string) ([]condition, error) {
	if len(src) > 8192 || !utf8.ValidString(src) || strings.ContainsRune(src, 0) {
		return nil, invalid
	}
	var lines []string
	for line := range strings.SplitSeq(src, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
		if len(lines) > 30 {
			return nil, invalid
		}
	}
	start := []string{"## tangdown:주제", "- 이 문서는 `policy` 의 `Subscription` 이다", "## tangdown:참조", "- `비교` 는 `tangstd/expression` 에서 참조한다", "## tangdown:규칙"}
	if len(lines) < 9 || !slices.Equal(lines[:5], start) {
		return nil, invalid
	}
	lines = lines[5:]
	var conditions []condition
	seen := map[string]bool{}
	for len(lines) > 0 && lines[0] != "## tangdown:사안" {
		parts := subscriptionLine.FindStringSubmatch(lines[0])
		if parts == nil || len(conditions) >= 8 {
			return nil, invalid
		}
		c := condition{parts[1], parts[2], parts[3], parts[5], parts[6]}
		if seen[c.name] || !valid(c.name) || c.name == "비교" || c.name == "수신" {
			return nil, invalid
		}
		seen[c.name] = true
		if c.fn == "HasKey" {
			if c.field != "payload" || c.key != "" || parts[4] != "key" {
				return nil, invalid
			}
		} else {
			if (c.key != "") != (c.field == "payload") || c.fn == "Equals" && parts[4] != "target" || c.fn == "IsTrue" && (parts[4] != "" || c.field != "payload") {
				return nil, invalid
			}
		}
		conditions = append(conditions, c)
		lines = lines[1:]
	}
	n := len(conditions)
	if n == 0 || len(lines) != 2*n+1 || lines[0] != "## tangdown:사안" || lines[1] != "- `수신` 의 경우에" {
		return nil, invalid
	}
	for i, c := range conditions {
		role := "예외"
		if i == 0 {
			role = "일반"
		}
		prefix := strconv.Itoa(i+1) + ". `" + c.name + "` "
		if lines[i+2] != prefix+"은 "+role+" 규칙이다" && lines[i+2] != prefix+"는 "+role+" 규칙이다" {
			return nil, invalid
		}
		if i > 0 {
			prefix = strconv.Itoa(n+i) + ". `" + c.name + "` "
			suffix := " `" + conditions[0].name + "` 무효다"
			if lines[n+i+1] != prefix+"이면"+suffix && lines[n+i+1] != prefix+"면"+suffix {
				return nil, invalid
			}
		}
	}
	return conditions, nil
}

// 형 변환으로 문자열 "true"가 불린 true로 판정되지 않게 한다.
func (c condition) bind(ctx tangine.Context, g *tangine.Graph, base *tangine.Rule, fields map[string]string, payload map[string]json.RawMessage) *tangine.Rule {
	var value any = fields[c.field]
	fn := expression.Equals
	arg := "target"
	if c.fn == "HasKey" {
		fn = expression.HasKey
		value = payload
		arg = "key"
	} else if c.fn == "IsTrue" {
		fn = expression.IsTrue
		value = string(payload[c.key]) == "true"
	} else if c.field == "payload" {
		var text string
		raw := payload[c.key]
		if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &text) == nil {
			value = text
		} else {
			value = ""
		}
	}
	add := g.Rule
	if base != nil {
		add = g.Except
	}
	// 실제 값은 일회성 맥락에만 넣는다. 그래프 규칙 ID에는 이름만 남긴다.
	ctx.Set(c.name, value)
	node := add(fn).With(tangine.InSpec{Name: "value", Value: tangine.CtxRef{Path: []string{c.name}}})
	if c.fn != "IsTrue" {
		node.With(tangine.InSpec{Name: arg, Value: c.arg})
	}
	if base != nil {
		node.Attacks(base)
	}
	return node
}

func subscriptionMatches(raw []byte, req frame, payload map[string]json.RawMessage) (bool, error) {
	var src string
	if json.Unmarshal(raw, &src) != nil {
		return false, invalid
	}
	list, err := compileSubscription(src)
	if err != nil {
		return false, err
	}
	kind, to := req.Kind, req.Recipient
	if kind == "" {
		kind = "report"
	}
	if req.ReplyTo != nil {
		to = req.ReplyTo.Publisher
	}
	fields := map[string]string{"publisher": req.Publisher, "topic": req.Topic, "id": req.ID, "subject": req.Subject, "occurred_at": req.OccurredAt, "recipient": to, "kind": kind}
	g := tangine.NewGraph("수신")
	ctx := tangine.NewContext()
	base := list[0].bind(ctx, g, nil, fields, payload)
	for _, c := range list[1:] {
		c.bind(ctx, g, base, fields, payload)
	}
	verdict, _, err := g.Evaluate(ctx)
	return verdict > 0, err
}
