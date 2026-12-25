package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

const maxSize = 1 << 20

type frame struct {
	Type              string             `json:"type"`
	Version           int                `json:"version"`
	Instance          string             `json:"instance,omitempty"`
	Publish           []string           `json:"publish,omitempty"`
	Subscribe         []string           `json:"subscribe,omitempty"`
	SubscriptionRules []subscriptionRule `json:"subscription_rules,omitempty"`
	Publisher         string             `json:"publisher,omitempty"`
	ID                string             `json:"id,omitempty"`
	Topic             string             `json:"topic,omitempty"`
	OccurredAt        string             `json:"occurred_at,omitempty"`
	Subject           string             `json:"subject,omitempty"`
	Payload           json.RawMessage    `json:"payload,omitempty"`
	Kind              string             `json:"kind,omitempty"`
	Recipient         string             `json:"recipient,omitempty"`
	ReplyTo           *ref               `json:"reply_to,omitempty"`
	Code              string             `json:"code,omitempty"`
}

// ref는 메시지 하나를 가리킨다. reply_to는 이 메시지가 답하는 요청이고, 답은 그 요청의 발행자만 받는다.
type ref struct {
	Publisher string `json:"publisher"`
	ID        string `json:"id"`
}

var invalid = errors.New("invalid message")

func unique(d *json.Decoder, depth int) error {
	if depth > 128 {
		return invalid
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return e
			}
			k, ok := key.(string)
			if !ok || seen[k] {
				return invalid
			}
			seen[k] = true
			if e = unique(d, depth+1); e != nil {
				return e
			}
		}
	case json.Delim('['):
		for d.More() {
			if e := unique(d, depth+1); e != nil {
				return e
			}
		}
	default:
		return nil
	}
	_, e = d.Token()
	return e
}
func valid(s string) bool {
	return len(s) <= 256 && strings.TrimSpace(s) != "" && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\n\r")
}
func topics(a []string) bool {
	if a == nil {
		return false
	}
	seen := map[string]bool{}
	for _, s := range a {
		if !valid(s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

// decode는 JSON 객체 한 건을 읽는다. 객체가 아니면 obj가 nil이고, 자료형이 맞지 않으면 typed가 거짓이다.
func decode(data []byte) (f frame, obj map[string]json.RawMessage, typed bool) {
	if !utf8.Valid(data) {
		return f, nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if unique(d, 0) != nil {
		return f, nil, false
	}
	if _, e := d.Token(); e != io.EOF {
		return f, nil, false
	}
	if json.Unmarshal(data, &obj) != nil || obj == nil {
		return f, nil, false
	}
	return f, obj, json.Unmarshal(data, &f) == nil
}

// exact는 required가 모두 있고 optional 말고 다른 키가 없는지 본다. null은 없는 것이 아니라 잘못이다.
func exact(obj map[string]json.RawMessage, required []string, optional ...string) bool {
	n := 0
	for _, k := range required {
		if obj[k] == nil || string(obj[k]) == "null" {
			return false
		}
		n++
	}
	for _, k := range optional {
		if v, ok := obj[k]; ok {
			if string(v) == "null" {
				return false
			}
			n++
		}
	}
	return n == len(obj)
}

var publicationFields = []string{"id", "topic", "occurred_at", "subject", "payload"}

// publishable은 발행 한 건의 값을 본다. 필드가 다 있는지는 exact가 본다.
func publishable(f frame, replyTo json.RawMessage) bool {
	_, e := time.Parse(time.RFC3339Nano, f.OccurredAt)
	return e == nil && valid(f.ID) && valid(f.Topic) && valid(f.Subject) && len(f.Payload) > 0 && f.Payload[0] == '{' &&
		(replyTo == nil || referable(replyTo))
}

func referable(data json.RawMessage) bool {
	var obj map[string]json.RawMessage
	var r ref
	return json.Unmarshal(data, &obj) == nil && json.Unmarshal(data, &r) == nil &&
		exact(obj, []string{"publisher", "id"}) && valid(r.Publisher) && valid(r.ID)
}

// encode는 <, >, &를 늘려 쓰지 않는 JSON이다. 크기도 이 꼴로 잰다.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// size는 발행을 wss 구독자에게 보낼 delivery의 바이트 수다. 접수한 발행은 이 꼴로도 상한 안에 들어야 한다.
func size(f frame) int {
	f.Type = "delivery"
	encoded, e := encode(f)
	if e != nil {
		return maxSize + 1
	}
	return len(encoded)
}

func parse(data []byte) (f frame, object, fields bool) {
	f, obj, typed := decode(data)
	if !typed {
		return f, obj != nil, false
	}
	has := func(names []string, optional ...string) bool {
		return exact(obj, append([]string{"type", "version"}, names...), optional...)
	}
	switch f.Type {
	case "register":
		fields = has([]string{"instance", "publish", "subscribe"}, "subscription_rules") && exactRules(obj["subscription_rules"]) && valid(f.Instance) && topics(f.Publish) && topics(f.Subscribe)
	case "unregister":
		fields = has([]string{"instance"}) && valid(f.Instance)
	case "publish":
		fields = has(append([]string{"publisher"}, publicationFields...), "reply_to", "kind", "recipient") && validRouting(f, obj) && valid(f.Publisher) && publishable(f, obj["reply_to"]) && size(f) <= maxSize
	case "ack":
		fields = has([]string{"publisher", "id"}) && valid(f.Publisher) && valid(f.ID)
	}
	return f, true, fields
}

// 생략된 kind는 구판 보고다. 명시한 빈 수신자는 전역으로 승격하지 않는다.
func validRouting(f frame, obj map[string]json.RawMessage) bool {
	if _, ok := obj["kind"]; ok && f.Kind != "report" && f.Kind != "command" {
		return false
	}
	if _, ok := obj["recipient"]; ok && !valid(f.Recipient) {
		return false
	}
	if f.ReplyTo == nil {
		return true
	}
	return f.Kind != "command" && (f.Recipient == "" || f.Recipient == f.ReplyTo.Publisher)
}
