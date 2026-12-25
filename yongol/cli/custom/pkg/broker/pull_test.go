package broker

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPullFields(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"type":"pull","version":1,"limit":1,"wait":0}`:                      true,
		`{"type":"pull","version":1,"limit":100,"wait":30,"reply_to_id":"a"}`: true,
		`{"type":"pull","version":1,"limit":101,"wait":0}`:                    false,
		`{"type":"pull","version":1,"limit":1,"wait":31}`:                     false,
		`{"type":"pull","version":1,"limit":1,"wait":0,"reply_to_id":""}`:     false,
		`{"type":"pull","version":1,"limit":1,"wait":0,"wait":1}`:             false,
		`{"type":"pull","version":1,"limit":1,"wait":0,"recipient":"other"}`:  false,
	} {
		if _, ok := parsePull([]byte(raw)); ok != want {
			t.Fatalf("%s = %v", raw, ok)
		}
	}
}

func TestPersonalFileAndFilteredPull(t *testing.T) {
	d := newDistributed(t)
	before := ownerAllowed
	t.Cleanup(func() { ownerAllowed = before })
	ownerAllowed = func(email string) bool { return email == "owner@example.test" }
	d.exec(`INSERT INTO tongmun.users(id,issuer,subject,email) VALUES ('user-1','issuer','subject','owner@example.test')`)
	d.exec(`UPDATE tongmun.approvals SET owner='user-1'`)
	a := d.delegated("sender", "user-1")
	b := d.delegated("receiver", "user-1")
	file := filePrefix + strings.Repeat("a", 43)
	d.exec(`INSERT INTO tongmun.files(file,owner,message_id,size,sha256,store,object,status,url_until) VALUES ($1,'sender','one',32,'test','local','example','ready',now())`, file)
	msg := distributedMessage("one", 1)
	msg.Payload = json.RawMessage(`{"file_id":"` + file + `"}`)
	d.receive(a, msg, "accepted")
	d.rows("one", 1, 1)
	read := func(session *session, filter, id string) {
		t.Helper()
		fs, ok, err := backlog(d.ctx, d.b, session.instance, session.credential, 1, filter)
		if err != nil || !ok || id == "" && len(fs) != 0 || id != "" && (len(fs) != 1 || fs[0].ID != id) {
			t.Fatalf("pull %s %s: %v %v %d", id, filter, ok, err, len(fs))
		}
	}
	read(b, "missing", "")
	read(b, "", "one")
	var readers int
	check := func(n int) {
		t.Helper()
		if err := d.a.QueryRow(d.ctx, `SELECT count(*) FROM tongmun.file_readers JOIN tongmun.file_publications USING (publisher,id) WHERE delivered AND subscribed AND instance='receiver'`).Scan(&readers); err != nil || readers != n {
			t.Fatalf("view %d %v", readers, err)
		}
	}
	check(1)
	d.exec(`UPDATE tongmun.files SET file='mismatch'`)
	check(0)
	d.exec(`UPDATE tongmun.files SET file=$1`, file)
	r := distributedMessage("reply", 1)
	r.Kind, r.Publisher, r.Recipient = "report", "receiver", "sender"
	r.ReplyTo = &ref{Publisher: "sender", ID: "one"}
	d.receive(b, r, "accepted")
	read(a, "other", "")
	read(a, "one", "reply")
	d.receive(b, frame{Type: "ack", Version: 1, Publisher: "sender", ID: "one"}, "acked")
	read(b, "", "")
	check(0)
}
