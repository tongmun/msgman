package broker

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSubscriptionEnvelope(t *testing.T) {
	prefix := `{"type":"register","version":1,"instance":"a","publish":[],"subscribe":["task"]`
	for _, test := range []struct {
		tail         string
		valid, empty bool
	}{
		{"", true, false}, {`,"subscription_rules":[]`, true, true}, {`,"subscription_rules":null`, false, false},
		{`,"subscription_rules":[{"Topic":"task","tangdown":"x"}]`, false, false},
		{`,"subscription_rules":[{"topic":"task","tangdown":"x","extra":1}]`, false, false},
		{`,"subscription_rules":[{"topic":"task","topic":"task","tangdown":"x"}]`, false, false},
	} {
		f, _, ok := parse([]byte(prefix + test.tail + "}"))
		if ok != test.valid || ok && (f.SubscriptionRules != nil) != test.empty {
			t.Fatal(test.tail)
		}
	}
}
func TestSubscriptionLimits(t *testing.T) {
	rule := subscriptionTask("ok")[0]
	dup := []subscriptionRule{rule, rule}
	for _, items := range [][]subscriptionRule{dup, {{"x", rule.Tangdown}}, {{"task", strings.Repeat(" ", 8193)}}, make([]subscriptionRule, 33)} {
		if _, e := registrationRules(subscriptionRegistration("a", items)); e == nil {
			t.Fatal("허용되지 않은 조건")
		}
	}
	for _, src := range []string{
		rule.Tangdown + "## tangdown:업무", rule.Tangdown + "\n- 추가", strings.Replace(rule.Tangdown, "tangstd/expression", "external/pkg", 1),
		strings.Replace(rule.Tangdown, "Equals", "Do", 1), strings.Replace(rule.Tangdown, "payload", "approval", 1),
		strings.Replace(rule.Tangdown, "일반", "예외", 1), strings.Replace(rule.Tangdown, "target", "key", 1),
	} {
		if _, e := compileSubscription(src); e == nil {
			t.Error(src)
		}
	}
}
func TestSubscriptionConditions(t *testing.T) {
	src := subscriptionText("true")
	check := func(src, raw string, f frame, want bool) {
		t.Helper()
		encoded, _ := json.Marshal(src)
		var body map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			t.Fatal(err)
		}
		got, e := subscriptionMatches(encoded, f, body)
		if got != want || e != nil {
			t.Fatalf("%s %s %v %v", src, raw, got, e)
		}
	}
	for _, body := range []string{`{"type":true}`, `{"type":1}`, `{"type":null}`, `{}`} {
		check(src, body, frame{}, false)
	}
	check(src, `{"type":"true"}`, frame{}, true)
	for field, want := range map[string]string{"recipient": "requester", "kind": "report"} {
		check(strings.Replace(subscriptionText(want), `맥락["payload"]["type"]`, `맥락["`+field+`"]`, 1), "{}", frame{ReplyTo: &ref{Publisher: "requester"}}, true)
	}
	extra := strings.NewReplacer("'", "`").Replace(`- '취소' 는 {value: 맥락["payload"]["cancel"]} 를 기준으로 하는 '비교'.'IsTrue' 쓰는 규칙이다
- '차단' 은 {value: 맥락["payload"], key: "blocked"} 을 기준으로 하는 '비교'.'HasKey' 쓰는 규칙이다
`)
	src = strings.Replace(src, "## tangdown:사안", extra+"## tangdown:사안", 1) + strings.NewReplacer("'", "`").Replace(`  2. '취소' 는 예외 규칙이다
  3. '차단' 은 예외 규칙이다
  4. '취소' 이면 '대상' 무효다
  5. '차단' 이면 '대상' 무효다
`)
	check(src, `{"type":"true","cancel":true}`, frame{}, false)
	check(src, `{"type":"true","blocked":null}`, frame{}, false)
	check(src, `{"type":"true","cancel":"true"}`, frame{}, true)
}
