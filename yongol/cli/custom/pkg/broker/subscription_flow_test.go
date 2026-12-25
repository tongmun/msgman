package broker

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// subscriptionText는 payload.type이 want일 때만 수신하는 조건 원문이다.
func subscriptionText(want string) string {
	return strings.NewReplacer("'", "`", "WANT", want).Replace(`## tangdown:주제
- 이 문서는 'policy' 의 'Subscription' 이다
## tangdown:참조
- '비교' 는 'tangstd/expression' 에서 참조한다
## tangdown:규칙
- '대상' 은 {value: 맥락["payload"]["type"], target: "WANT"} 을 기준으로 하는 '비교'.'Equals' 쓰는 규칙이다
## tangdown:사안
- '수신' 의 경우에
  1. '대상' 은 일반 규칙이다
`)
}

func subscriptionRegistration(name string, rules []subscriptionRule) frame {
	req := distributedRegistration(name, "task")
	req.SubscriptionRules = rules
	return req
}

func subscriptionTask(want string) []subscriptionRule {
	return []subscriptionRule{{Topic: "task", Tangdown: subscriptionText(want)}}
}

// subscriptionMessage는 sender의 발행이다. target이 비면 전역이다.
func subscriptionMessage(id, kind, target, payloadType string) frame {
	req := distributedMessage(id, 1)
	req.Kind, req.Recipient = kind, target
	req.Payload = json.RawMessage(fmt.Sprintf(`{"type":%q}`, payloadType))
	return req
}

// receivers는 메시지가 저장됐는지와 전달 기록이 생긴 인스턴스를 본다.
func (d *distributed) receivers(publisher, id string, stored bool, want ...string) {
	d.t.Helper()
	var found bool
	var got []string
	if err := d.b.QueryRow(d.ctx, `
		SELECT EXISTS (SELECT 1 FROM tongmun.messages WHERE publisher=$1 AND id=$2),
		       ARRAY(SELECT instance FROM tongmun.deliveries WHERE publisher=$1 AND id=$2 ORDER BY instance)`, publisher, id).Scan(&found, &got); err != nil || found != stored || !slices.Equal(got, want) {
		d.t.Fatalf("%s: 저장 %v 수신 %v, 기대 %v %v (%v)", id, found, got, stored, want, err)
	}
}

// rules는 원장에 남은 조건이 주제 하나의 원문 그대로인지, text가 비면 조건이 없는지 본다.
func (d *distributed) rules(db *pgxpool.Pool, name, text string) {
	d.t.Helper()
	var same bool
	if err := db.QueryRow(d.ctx, `
		SELECT COALESCE(subscription_rules, '{}'::jsonb) = CASE WHEN $2::text = '' THEN '{}'::jsonb ELSE jsonb_build_object('task', $2::text) END
		FROM tongmun.registrations WHERE instance=$1`, name, text).Scan(&same); err != nil || !same {
		d.t.Fatalf("%s 저장된 조건이 다르다 (%v)", name, err)
	}
}

// newSubscription은 sender를 a 풀에 등록하고 receiver와 peer는 b 풀에서 소유권만 얻게 한다.
func newSubscription(t *testing.T) (d *distributed, sender, receiver, peer credential) {
	t.Helper()
	d = newDistributed(t)
	d.exec(`INSERT INTO tongmun.approvals(instance,token_hash,expires_at,publish,subscribe) VALUES ('peer',$1,now()+interval '1 hour','{task}','{task}')`, digest([]byte("peer")))
	sender = d.claimed(d.a, "sender")
	d.expect(d.a, "sender", sender, false, distributedRegistration("sender"), "registered", "")
	return d, sender, d.claimed(d.b, "receiver"), d.claimed(d.b, "peer")
}

func TestSubscriptionRegistration(t *testing.T) {
	d, sender, receiver, _ := newSubscription(t)
	publish := func(id string, want ...string) {
		t.Helper()
		d.expect(d.a, "sender", sender, true, subscriptionMessage(id, "report", "", "note"), "accepted", "")
		d.receivers("sender", id, true, want...)
	}

	// 조건이 없으면 생략해도 등록되고 모두 받는다.
	d.expect(d.b, "receiver", receiver, false, subscriptionRegistration("receiver", nil), "registered", "")
	d.rules(d.a, "receiver", "")
	publish("none", "receiver")

	d.expect(d.b, "receiver", receiver, true, subscriptionRegistration("receiver", subscriptionTask("decision_required")), "registered", "")
	d.rules(d.a, "receiver", subscriptionText("decision_required"))
	publish("filtered")

	// 생략은 기존 조건을 지우지 못한다. 새 연결의 첫 등록이어도 같다.
	for _, registered := range []bool{true, false} {
		got, err := handle(d.ctx, d.a, "receiver", receiver, registered, subscriptionRegistration("receiver", nil))
		if err != nil || got.Type != "error" || got.Code == "" {
			t.Fatalf("조건 생략 등록: %s %q (%v)", got.Type, got.Code, err)
		}
		d.rules(d.b, "receiver", subscriptionText("decision_required"))
	}
	publish("kept")

	// 한 풀에서 바꾼 조건이 다른 풀의 발행에 바로 적용된다.
	d.expect(d.b, "receiver", receiver, true, subscriptionRegistration("receiver", subscriptionTask("note")), "registered", "")
	d.rules(d.a, "receiver", subscriptionText("note"))
	publish("replaced", "receiver")

	d.expect(d.b, "receiver", receiver, true, subscriptionRegistration("receiver", subscriptionTask("decision_required")), "registered", "")
	publish("restored")
	d.expect(d.b, "receiver", receiver, true, subscriptionRegistration("receiver", []subscriptionRule{}), "registered", "")
	d.rules(d.a, "receiver", "")
	publish("cleared", "receiver")

	d.expect(d.b, "receiver", receiver, true, subscriptionRegistration("receiver", nil), "registered", "")
}

func TestSubscriptionPublish(t *testing.T) {
	d, sender, receiver, peer := newSubscription(t)
	d.expect(d.b, "receiver", receiver, false, subscriptionRegistration("receiver", subscriptionTask("decision_required")), "registered", "")
	publish := func(id, kind, target, payloadType string, want ...string) {
		t.Helper()
		d.expect(d.a, "sender", sender, true, subscriptionMessage(id, kind, target, payloadType), "accepted", "")
		d.receivers("sender", id, true, want...)
	}
	undeliverable := func(id, target, payloadType string) {
		t.Helper()
		d.expect(d.a, "sender", sender, true, subscriptionMessage(id, "command", target, payloadType), "error", "전달 불가")
		d.receivers("sender", id, false)
	}

	// 전역 보고는 받을 이가 없어도 접수하고, 지정 명령은 실패한다.
	publish("global-zero", "report", "", "note")
	undeliverable("command-zero", "receiver", "note")
	d.next(d.b, "receiver", receiver, "")
	publish("command-one", "command", "receiver", "decision_required", "receiver")
	d.next(d.b, "receiver", receiver, "command-one")

	// 조건은 그 조건을 등록한 인스턴스만 거른다.
	d.expect(d.b, "peer", peer, false, subscriptionRegistration("peer", nil), "registered", "")
	publish("global-peer", "report", "", "note", "peer")
	publish("global-both", "report", "", "decision_required", "peer", "receiver")

	// 조건이 맞아도 지정 대상과 구독 권한은 넓어지지 않는다.
	publish("only-peer", "command", "peer", "decision_required", "peer")
	d.exec(`UPDATE tongmun.approvals SET subscribe='{}' WHERE instance='receiver'`)
	publish("no-acl", "report", "", "decision_required", "peer")
	undeliverable("command-no-acl", "receiver", "decision_required")
}

func TestSubscriptionReply(t *testing.T) {
	d, sender, receiver, peer := newSubscription(t)
	d.expect(d.a, "sender", sender, true, subscriptionRegistration("sender", subscriptionTask("decision_required")), "registered", "")
	d.expect(d.b, "receiver", receiver, false, subscriptionRegistration("receiver", nil), "registered", "")
	d.expect(d.b, "peer", peer, false, subscriptionRegistration("peer", nil), "registered", "")
	d.expect(d.a, "sender", sender, true, subscriptionMessage("request", "command", "receiver", "note"), "accepted", "")
	d.next(d.b, "receiver", receiver, "request")

	reply := func(id, payloadType string) frame {
		req := subscriptionMessage(id, "report", "", payloadType)
		req.Publisher, req.ReplyTo = "receiver", &ref{Publisher: "sender", ID: "request"}
		return req
	}
	d.expect(d.b, "receiver", receiver, true, reply("reply-zero", "note"), "error", "전달 불가")
	d.receivers("receiver", "reply-zero", false)
	d.expect(d.b, "receiver", receiver, true, reply("reply-one", "decision_required"), "accepted", "")
	d.receivers("receiver", "reply-one", true, "sender")
	d.next(d.a, "sender", sender, "reply-one")
	d.next(d.b, "peer", peer, "")
}

func TestSubscriptionNotReevaluated(t *testing.T) {
	d, sender, receiver, _ := newSubscription(t)
	d.expect(d.b, "receiver", receiver, false, subscriptionRegistration("receiver", subscriptionTask("decision_required")), "registered", "")
	matched := subscriptionMessage("matched", "report", "", "decision_required")
	missed := subscriptionMessage("missed", "report", "", "note")
	repeat := func() {
		t.Helper()
		for _, db := range []*pgxpool.Pool{d.a, d.b} {
			d.expect(db, "sender", sender, true, matched, "accepted", "")
			d.expect(db, "sender", sender, true, missed, "accepted", "")
		}
		d.receivers("sender", "matched", true, "receiver")
		d.receivers("sender", "missed", true)
	}
	repeat()
	d.next(d.b, "receiver", receiver, "matched")
	d.next(d.b, "receiver", receiver, "")

	// 조건이 반대로 바뀐 뒤에도 중복 발행은 처음 판정을 따르고, 미확인 배달은 다시 온다.
	fresh := d.claimed(d.a, "receiver")
	d.expect(d.a, "receiver", fresh, false, subscriptionRegistration("receiver", subscriptionTask("note")), "registered", "")
	repeat()
	d.next(d.a, "receiver", fresh, "matched")
	d.next(d.a, "receiver", fresh, "")

	// 저장된 조건이 손상돼도 이미 접수한 발행과 배달은 조건을 읽지 않는다.
	d.exec(`UPDATE tongmun.registrations SET subscription_rules=jsonb_build_object('task','손상된 조건'::text) WHERE instance='receiver'`)
	repeat()
	d.exec(`UPDATE tongmun.deliveries SET pending=true WHERE instance='receiver' AND id='matched'`)
	d.next(d.b, "receiver", fresh, "matched")
}

func TestSubscriptionDamaged(t *testing.T) {
	d := newDistributed(t)
	d.exec(`UPDATE tongmun.approvals SET publish='{task,other}', subscribe='{task,other}'`)
	sender, receiver := d.claimed(d.a, "sender"), d.claimed(d.b, "receiver")
	registration := distributedRegistration("sender")
	registration.Publish = []string{"task", "other"}
	d.expect(d.a, "sender", sender, false, registration, "registered", "")
	registration = distributedRegistration("receiver", "task", "other")
	registration.SubscriptionRules = subscriptionTask("decision_required")
	d.expect(d.b, "receiver", receiver, false, registration, "registered", "")
	d.exec(`UPDATE tongmun.registrations SET subscription_rules=jsonb_build_object('task','손상된 조건'::text) WHERE instance='receiver'`)

	for _, db := range []*pgxpool.Pool{d.a, d.b} {
		if got, err := handle(d.ctx, db, "sender", sender, true, subscriptionMessage("damaged", "report", "", "decision_required")); err == nil {
			t.Fatalf("손상된 조건으로 접수: %s %q", got.Type, got.Code)
		}
		d.receivers("sender", "damaged", false)
	}

	// 조건이 손상되지 않은 다른 주제는 그대로 발행한다.
	other := subscriptionMessage("other", "report", "", "note")
	other.Topic = "other"
	d.expect(d.a, "sender", sender, true, other, "accepted", "")
	d.receivers("sender", "other", true, "receiver")

	// 조건을 고치면 실패했던 발행을 같은 id로 다시 낼 수 있다.
	d.expect(d.b, "receiver", receiver, true, registration, "registered", "")
	d.expect(d.a, "sender", sender, true, subscriptionMessage("damaged", "report", "", "decision_required"), "accepted", "")
	d.receivers("sender", "damaged", true, "receiver")
}
